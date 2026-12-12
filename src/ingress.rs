//! Admission, DNS request handling and bounded task draining for encrypted listeners.
use crate::limits::{Denied, Limiter, Permit};
use crate::{
    metrics::{Counter, Diagnostic},
    protocol,
    resolver::{Delivery, ForcedShutdown, Resolver},
};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::{JoinError, JoinSet},
    time::timeout,
};

#[derive(Clone)]
pub struct Ingress {
    pub resolver: Arc<Resolver>,
    pub queries: Arc<Semaphore>,
    pub connections: Arc<Semaphore>,
    pub source_limits: Arc<Limiter>,
    pub stop: watch::Receiver<bool>,
    pub io_timeout: Duration,
    pub shutdown_grace: Duration,
    pub max_streams: usize,
}

impl Ingress {
    pub fn settle<T>(&self, listener: &str, result: Result<T, JoinError>) {
        if let Err(error) = result
            && error.is_panic()
        {
            self.resolver.metrics().record(Diagnostic::QueryTaskPanics);
            eprintln!("PariNS {listener} task panicked; listener keeps serving: {error}");
        }
    }

    pub fn admit_connection(&self, peer: IpAddr) -> Option<Permit> {
        self.source_limits
            .try_connection(peer)
            .map_err(|reason| {
                self.rejected(reason, Counter::SourceConnectionsRejected);
            })
            .ok()
    }

    pub fn admit_query(&self, peer: IpAddr) -> Option<Permit> {
        self.source_limits
            .try_query(peer)
            .map_err(|reason| {
                self.rejected(reason, Counter::SourceQueriesRejected);
            })
            .ok()
    }

    pub(crate) fn admit_tcp_connection(
        &self,
        peer: IpAddr,
    ) -> Option<(OwnedSemaphorePermit, Permit)> {
        if let Ok(permit) = self.connections.clone().try_acquire_owned()
            && let Some(source) = self.admit_connection(peer)
        {
            return Some((permit, source));
        }
        self.resolver.metrics().inc(Counter::ConnectionsRejected);
        None
    }

    pub(crate) fn admit_query_permits_borrowed(
        &self,
        peer: IpAddr,
    ) -> Option<(Permit, tokio::sync::SemaphorePermit<'_>)> {
        let source = self.admit_query(peer)?;
        let permit = self.queries.try_acquire().ok()?;
        Some((source, permit))
    }

    pub(crate) fn admit_query_permits_owned(
        &self,
        peer: IpAddr,
    ) -> Option<(Permit, OwnedSemaphorePermit)> {
        let source = self.admit_query(peer)?;
        let permit = self.queries.clone().try_acquire_owned().ok()?;
        Some((source, permit))
    }

    pub async fn stopped(&self) {
        let mut stop = self.stop.clone();
        let _ = stop.wait_for(|stopping| *stopping).await;
    }

    pub async fn drain<T: 'static>(&self, tasks: &mut JoinSet<T>, cause: ForcedShutdown) {
        self.drain_inner(tasks, Some(cause)).await;
    }

    async fn drain_inner<T: 'static>(&self, tasks: &mut JoinSet<T>, cause: Option<ForcedShutdown>) {
        if timeout(self.shutdown_grace, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            if let Some(cause) = cause
                && *self.stop.borrow()
            {
                self.resolver.force_shutdown(cause);
            }
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    pub(crate) async fn serve_tcp<P, A, F, Fut>(
        &self,
        listener: TcpListener,
        name: &'static str,
        drain_cause: Option<ForcedShutdown>,
        mut admit: A,
        mut handle: F,
    ) -> anyhow::Result<()>
    where
        P: Send + 'static,
        A: FnMut(&Self, IpAddr) -> Option<P>,
        F: FnMut(&Self, TcpStream, SocketAddr, P) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut stop = self.stop.clone();
        let mut tasks = JoinSet::new();
        let mut accepting = crate::transport::accept::Acceptor::new(&listener);
        let outcome = loop {
            if *stop.borrow() {
                break Ok(());
            }
            tokio::select! {
                _ = stop.changed() => break Ok(()),
                Some(result) = tasks.join_next(), if !tasks.is_empty() => self.settle(name, result),
                accepted = accepting.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => break Err(error.into()),
                    };
                    let Some(permit) = admit(self, peer.ip()) else {
                        continue;
                    };
                    tasks.spawn(handle(self, stream, peer, permit));
                }
            }
        };
        drop(listener);
        self.drain_inner(&mut tasks, drain_cause).await;
        outcome
    }

    fn rejected(&self, reason: Denied, counter: Counter) {
        self.resolver.metrics().inc(counter);
        if matches!(reason, Denied::TableFull) {
            self.resolver.metrics().inc(Counter::SourceTableFull);
        }
    }

    pub async fn handle_with_transport(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
    ) -> Option<Vec<u8>> {
        let (response, delivery) = self.handle_for_delivery(bytes, peer, transport).await;
        if let Some(delivery) = delivery {
            delivery.delivered();
        }
        response
    }

    pub(crate) async fn handle_for_delivery(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
    ) -> (Option<Vec<u8>>, Option<Delivery<'_>>) {
        self.resolver.metrics().inc(Counter::EncryptedReceived);
        let Some(_permits) = self.admit_query_permits_borrowed(peer) else {
            self.resolver.metrics().inc(Counter::EncryptedRejected);
            return self.rejected_reply(bytes, peer, transport);
        };
        let (reply, delivery) = self
            .resolver
            .resolve_wire_for_delivery(bytes, peer, transport, true)
            .await;
        (reply, Some(delivery))
    }

    fn rejected_reply(
        &self,
        bytes: &[u8],
        peer: IpAddr,
        transport: &str,
    ) -> (Option<Vec<u8>>, Option<Delivery<'_>>) {
        let reply = rejected_response(bytes);
        let delivery = self.resolver.rejected_for_delivery(
            bytes,
            peer,
            transport,
            reply.as_ref().map(|(r, _)| r),
        );
        (
            reply.and_then(|(reply, padding)| padding.encode_response(&reply, true).ok()),
            Some(delivery),
        )
    }
}

pub(crate) fn rejected_response(
    bytes: &[u8],
) -> Option<(hickory_proto::op::Message, protocol::Padding)> {
    match protocol::request(bytes) {
        protocol::Request::Forward(q) => Some((
            protocol::error_response(&q, hickory_proto::op::ResponseCode::ServFail),
            protocol::Padding::from_query(&q),
        )),
        protocol::Request::Reply(r, padding) => Some((r, padding)),
        protocol::Request::Drop => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ingress(stopping: bool) -> (watch::Sender<bool>, Ingress) {
        let config = crate::config::Config::parse(include_str!("../parins.example.toml")).unwrap();
        let (stop, receiver) = watch::channel(stopping);
        let ingress = Ingress {
            resolver: Arc::new(Resolver::from_config(&config)),
            queries: Arc::new(Semaphore::new(1)),
            connections: Arc::new(Semaphore::new(1)),
            source_limits: Arc::new(Limiter::new(&config.source_limits)),
            stop: receiver,
            io_timeout: Duration::from_secs(1),
            shutdown_grace: Duration::from_millis(20),
            max_streams: 1,
        };
        (stop, ingress)
    }

    #[tokio::test]
    async fn a_panicked_task_is_counted_and_a_cancelled_one_is_not() {
        let (_stop, ingress) = ingress(false);
        let panics = || {
            ingress
                .resolver
                .metrics()
                .diagnostics()
                .find(|(name, ..)| *name == "query_task_panics")
                .unwrap()
                .2
        };
        let mut tasks = JoinSet::new();
        tasks.spawn(async { panic!("test connection task panic") });
        ingress.settle("test", tasks.join_next().await.unwrap());
        assert_eq!(panics(), 1);
        tasks.spawn(std::future::pending::<()>()).abort();
        ingress.settle("test", tasks.join_next().await.unwrap());
        assert_eq!(panics(), 1);
    }

    #[tokio::test]
    async fn drain_forces_only_a_stopping_generation() {
        for stopping in [false, true] {
            let (_stop, ingress) = ingress(stopping);
            let mut tasks = JoinSet::new();
            tasks.spawn(std::future::pending::<()>());
            ingress.drain(&mut tasks, ForcedShutdown::QuicDrain).await;
            assert!(tasks.is_empty());
            assert_eq!(
                ingress.resolver.forced_shutdown(),
                stopping.then_some(ForcedShutdown::QuicDrain)
            );
        }
    }
}
