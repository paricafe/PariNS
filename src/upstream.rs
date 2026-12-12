//! A single upstream transaction.

use std::{
    net::SocketAddr,
    ops::{Deref, DerefMut},
    sync::{Mutex, OnceLock},
};

use anyhow::{Result, ensure};
use hickory_proto::op::Message;
use tokio::net::{TcpStream, UdpSocket};

use crate::protocol::{self, MAX_MESSAGE};
use crate::transport::tcp;
use crate::upstreams::{
    diagnostics::{ActualProtocol, AttemptScope, OptionalAttempt, Stage},
    not_sent,
};

const MAX_POOLED_UDP_BUFFERS: usize = 64;

fn udp_buffer_pool() -> &'static Mutex<Vec<Vec<u8>>> {
    static POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Vec::with_capacity(MAX_POOLED_UDP_BUFFERS)))
}

struct PooledBuffer(Vec<u8>);

impl PooledBuffer {
    fn take() -> Self {
        if let Ok(mut pool) = udp_buffer_pool().try_lock()
            && let Some(mut buf) = pool.pop()
        {
            if buf.len() != MAX_MESSAGE {
                buf.resize(MAX_MESSAGE, 0);
            }
            return Self(buf);
        }
        Self(vec![0; MAX_MESSAGE])
    }
}

impl Deref for PooledBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for PooledBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if self.0.capacity() >= MAX_MESSAGE
            && let Ok(mut pool) = udp_buffer_pool().try_lock()
            && pool.len() < MAX_POOLED_UDP_BUFFERS
        {
            pool.push(std::mem::take(&mut self.0));
        }
    }
}

pub(crate) async fn exchange_tcp_observed(
    query: &Message,
    address: SocketAddr,
    scope: Option<&AttemptScope>,
) -> Result<Message> {
    exchange_tcp_inner(query, address, scope, true).await
}

async fn exchange_tcp_inner(
    query: &Message,
    address: SocketAddr,
    scope: Option<&AttemptScope>,
    first: bool,
) -> Result<Message> {
    let mut attempt = OptionalAttempt::start(scope, ActualProtocol::Tcp);
    let result = async {
        attempt.stage(Stage::Connect);
        let mut stream = match TcpStream::connect(address).await {
            Ok(stream) => stream,
            Err(error) if first => return Err(not_sent(error)),
            Err(error) => return Err(error.into()),
        };
        let mut outbound = query.clone();
        if first {
            outbound.metadata.id = rand::random();
        }
        attempt.stage(Stage::RequestWrite);
        tcp::write_frame(
            &mut stream,
            &protocol::encode_hop(&outbound, false, false, 128, MAX_MESSAGE)?,
        )
        .await?;
        attempt.stage(Stage::ResponseRead);
        let wire = tcp::read_frame(&mut stream).await?;
        attempt.stage(Stage::Decode);
        let mut response = protocol::decode(&wire)?;
        attempt.stage(Stage::Validate);
        ensure!(
            protocol::matches_response(&outbound, &response) && !response.truncation,
            "invalid upstream TCP response"
        );
        response.metadata.id = query.id;
        Ok(response)
    }
    .await;
    attempt.finish(&result);
    result
}

pub async fn exchange(query: &Message, address: SocketAddr) -> Result<Message> {
    exchange_observed(query, address, None).await
}

pub(crate) async fn exchange_observed(
    query: &Message,
    address: SocketAddr,
    scope: Option<&AttemptScope>,
) -> Result<Message> {
    let mut attempt = OptionalAttempt::start(scope, ActualProtocol::Udp);
    let result = async {
        attempt.stage(Stage::Connect);
        let bind = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).await.map_err(not_sent)?;
        socket.connect(address).await.map_err(not_sent)?;
        let mut outbound = query.clone();
        outbound.metadata.id = rand::random();
        let wire = protocol::encode_hop(&outbound, false, false, 128, MAX_MESSAGE)?;
        attempt.stage(Stage::RequestWrite);
        socket.send(&wire).await.map_err(not_sent)?;
        let mut buffer = PooledBuffer::take();
        loop {
            attempt.stage(Stage::ResponseRead);
            let length = socket.recv(&mut buffer).await?;
            attempt.stage(Stage::Decode);
            let Ok(mut response) = protocol::decode(&buffer[..length]) else {
                continue;
            };
            attempt.stage(Stage::Validate);
            if !protocol::matches_response(&outbound, &response) {
                continue;
            }
            if response.truncation {
                attempt.finish(&Ok::<_, anyhow::Error>(()));
                ensure!(
                    scope.is_none_or(AttemptScope::remaining),
                    "upstream deadline exhausted before TCP"
                );
                response = exchange_tcp_inner(&outbound, address, scope, false).await?;
            }
            response.metadata.id = query.id;
            return Ok(response);
        }
    }
    .await;
    attempt.finish(&result);
    result
}
