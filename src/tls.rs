//! Verified TLS configuration and DNS-over-TLS adapters (RFC 7858 / RFC 8310).
//! A reused connection can retry a closure only until the first response byte arrives.

use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use hickory_proto::op::Message;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{ingress::Ingress, protocol, transport::tcp, upstreams::not_sent};

mod pool;
pub use pool::PoolSettings;
mod certificates;
pub(crate) use certificates::MAX_PEM_BYTES;
pub use certificates::{CertificateRole, CertificateSet, CertificateSources};
type ClientStream = tokio_rustls::client::TlsStream<TcpStream>;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub listen: SocketAddr,
    #[serde(flatten)]
    pub files: TlsFiles,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSettings {
    pub server_name: String,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

pub fn server_config(files: &TlsFiles, alpn: &[&[u8]]) -> Result<Arc<ServerConfig>> {
    server_config_with_key(load_identity(files)?, alpn)
}

pub fn server_config_with_key(key: Arc<CertifiedKey>, alpn: &[&[u8]]) -> Result<Arc<ServerConfig>> {
    server_config_with_resolver(Arc::new(FixedIdentity(key)), alpn)
}

pub(super) fn server_config_with_resolver(
    resolver: Arc<dyn ResolvesServerCert>,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>> {
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct FixedIdentity(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedIdentity {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub fn load_identity(files: &TlsFiles) -> Result<Arc<CertifiedKey>> {
    let certificate =
        certificates::read_pem_file(&files.cert_file).context("read TLS certificate")?;
    let private_key =
        certificates::read_pem_file(&files.key_file).context("read TLS private key")?;
    validate_pem_identity(&certificate, &private_key)
}

pub fn validate_management_identity(key: &CertifiedKey, host: &str) -> Result<()> {
    let name = ServerName::try_from(host.to_owned()).context("invalid management TLS name")?;
    let leaf = key.cert.first().context("TLS certificate chain is empty")?;
    let end_entity =
        webpki::EndEntityCert::try_from(leaf).context("invalid management TLS certificate")?;
    end_entity
        .verify_is_valid_for_subject_name(&name)
        .map_err(|_| ManagementNameMismatch)?;
    Ok(())
}

#[derive(Debug)]
pub struct ManagementNameMismatch;

impl fmt::Display for ManagementNameMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("management public_host does not match certificate SAN")
    }
}

impl std::error::Error for ManagementNameMismatch {}

pub fn validate_pem_identity(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<Arc<CertifiedKey>> {
    ensure!(
        certificate_pem.len() <= certificates::MAX_PEM_BYTES
            && private_key_pem.len() <= certificates::MAX_PEM_BYTES,
        "TLS PEM exceeds the 64 KiB size limit"
    );
    let certificates = CertificateDer::pem_slice_iter(certificate_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid PEM certificate chain")?;
    ensure!(!certificates.is_empty(), "PEM certificate chain is empty");
    let mut keys = PrivateKeyDer::pem_slice_iter(private_key_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid PEM private key")?;
    ensure!(
        keys.len() == 1,
        "provide exactly one unencrypted PEM private key"
    );
    checked_identity(certificates, keys.remove(0))
}

fn checked_identity(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>> {
    for (index, certificate) in certificates.iter().enumerate() {
        let (remaining, parsed) = X509Certificate::from_der(certificate.as_ref())
            .map_err(|_| anyhow::anyhow!("invalid TLS certificate chain"))?;
        ensure!(remaining.is_empty(), "trailing data in TLS certificate");
        ensure!(
            parsed.validity().is_valid(),
            "TLS certificate is not currently valid"
        );
        if index == 0 {
            let usage = parsed
                .extended_key_usage()
                .context("invalid TLS certificate extended key usage")?;
            ensure!(
                usage.is_none_or(|usage| usage.value.server_auth),
                "TLS certificate leaf does not allow server authentication"
            );
        }
    }
    let key = CertifiedKey::from_der(certificates, key, &rustls::crypto::ring::default_provider())?;
    key.keys_match()?;
    Ok(Arc::new(key))
}

pub(crate) fn client_config(ca_file: Option<&Path>, alpn: &[u8]) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_file {
        let pem = crate::private_files::read_regular(path, 1024 * 1024, "upstream CA file")?;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            roots.add(cert?)?;
        }
        ensure!(!roots.is_empty(), "TLS CA file has no certificates");
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

#[derive(Clone)]
pub struct Upstream {
    connector: TlsConnector,
    server_name: ServerName<'static>,
    pool: Option<Arc<pool::Pool>>,
}

impl Upstream {
    pub fn new(settings: &ClientSettings) -> Result<Self> {
        Self::with_pool(settings, &PoolSettings::default())
    }

    pub fn with_pool(settings: &ClientSettings, pool: &PoolSettings) -> Result<Self> {
        let server_name = ServerName::try_from(settings.server_name.clone())
            .context("invalid TLS upstream server name")?;
        let config = client_config(settings.ca_file.as_deref(), b"dot")?;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
            pool: pool.enabled.then(|| Arc::new(pool::Pool::new(pool))),
        })
    }

    pub async fn exchange(&self, query: &Message, address: SocketAddr) -> Result<Message> {
        self.exchange_inner(query, address, None).await
    }

    pub(crate) async fn exchange_observed(
        &self,
        query: &Message,
        address: SocketAddr,
        scope: &crate::upstreams::diagnostics::AttemptScope,
    ) -> Result<Message> {
        self.exchange_inner(query, address, Some(scope)).await
    }

    async fn exchange_inner(
        &self,
        query: &Message,
        address: SocketAddr,
        scope: Option<&crate::upstreams::diagnostics::AttemptScope>,
    ) -> Result<Message> {
        use crate::upstreams::diagnostics::{
            ActualProtocol, ConnectionUse, OptionalAttempt, Stage,
        };
        let mut attempt = OptionalAttempt::start(scope, ActualProtocol::Dot);
        let result = async {
            let Some(pool) = &self.pool else {
                attempt.connection(ConnectionUse::New);
                return transaction(
                    &mut self
                        .connect(address, &mut attempt)
                        .await
                        .map_err(not_sent)?,
                    query,
                    &mut attempt,
                )
                .await;
            };
            attempt.stage(Stage::Wait);
            let mut slot = pool.checkout(address).await;
            let cached = slot.take();
            let reused = cached.is_some();
            attempt.connection(if reused {
                ConnectionUse::Reused
            } else {
                ConnectionUse::New
            });
            let mut stream = match cached {
                Some(idle) => idle.stream,
                None => self
                    .connect(address, &mut attempt)
                    .await
                    .map_err(not_sent)?,
            };
            let response = match transaction(&mut stream, query, &mut attempt).await {
                Ok(response) => response,
                Err(error) if reused && error.is::<ClosedBeforeResponse>() => {
                    drop(stream);
                    attempt.finish(&Err::<(), _>(error));
                    ensure!(
                        scope.is_none_or(|scope| scope.remaining()),
                        "DoT deadline exhausted before reconnect"
                    );
                    attempt = OptionalAttempt::start(scope, ActualProtocol::Dot);
                    attempt.connection(ConnectionUse::New);
                    stream = self.connect(address, &mut attempt).await?;
                    transaction(&mut stream, query, &mut attempt).await?
                }
                Err(error) => return Err(error),
            };
            *slot = Some(pool::Idle {
                stream,
                address,
                returned: tokio::time::Instant::now(),
            });
            Ok(response)
        }
        .await;
        attempt.finish(&result);
        result
    }

    async fn connect(
        &self,
        address: SocketAddr,
        attempt: &mut crate::upstreams::diagnostics::OptionalAttempt,
    ) -> Result<ClientStream> {
        use crate::upstreams::diagnostics::Stage;
        attempt.stage(Stage::Connect);
        let stream = TcpStream::connect(address).await?;
        attempt.stage(Stage::TlsHandshake);
        let stream = self
            .connector
            .connect(self.server_name.clone(), stream)
            .await?;
        attempt.stage(Stage::Validate);
        ensure!(
            stream
                .get_ref()
                .1
                .alpn_protocol()
                .is_none_or(|p| p == b"dot"),
            "unexpected DoT ALPN"
        );
        Ok(stream)
    }
}

#[derive(Debug)]
struct ClosedBeforeResponse;

impl fmt::Display for ClosedBeforeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DoT connection closed before the first response byte")
    }
}

fn before_response(error: std::io::Error) -> anyhow::Error {
    use std::io::ErrorKind::*;
    if matches!(
        error.kind(),
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe | NotConnected
    ) {
        anyhow::Error::new(error).context(ClosedBeforeResponse)
    } else {
        error.into()
    }
}

async fn transaction(
    stream: &mut ClientStream,
    query: &Message,
    attempt: &mut crate::upstreams::diagnostics::OptionalAttempt,
) -> Result<Message> {
    use crate::upstreams::diagnostics::Stage;
    let mut outbound = query.clone();
    outbound.metadata.id = rand::random();
    attempt.stage(Stage::RequestWrite);
    tcp::write_frame(stream, &protocol::encode_upstream(&outbound, true)?)
        .await
        .map_err(before_response)?;
    stream.flush().await.map_err(before_response)?;
    attempt.stage(Stage::ResponseRead);
    let high = stream.read_u8().await.map_err(before_response)?;
    let length = u16::from_be_bytes([high, stream.read_u8().await?]);
    let wire = tcp::read_frame_body(stream, length).await?;
    attempt.stage(Stage::Decode);
    let mut response = protocol::decode(&wire)?;
    attempt.stage(Stage::Validate);
    ensure!(
        protocol::matches_response(&outbound, &response),
        "unrelated DoT upstream response"
    );
    ensure!(!response.truncation, "truncated DoT upstream response");
    response.metadata.id = query.id;
    Ok(response)
}

pub async fn serve(listener: TcpListener, tls: Arc<ServerConfig>, ingress: Ingress) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    ingress
        .serve_tcp(
            listener,
            "DoT",
            Some(crate::resolver::ForcedShutdown::DotDrain),
            Ingress::admit_tcp_connection,
            |ing, stream, peer, permit| {
                let acceptor = acceptor.clone();
                let ing = ing.clone();
                async move {
                    let _permit = permit;
                    let _ = connection(stream, peer, acceptor, ing).await;
                }
            },
        )
        .await
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    mut ingress: Ingress,
) -> Result<()> {
    let mut stream = tokio::select! {
        biased;
        _ = ingress.stop.changed() => return Ok(()),
        result = timeout(ingress.io_timeout, acceptor.accept(stream)) => result??,
    };
    ensure!(
        stream
            .get_ref()
            .1
            .alpn_protocol()
            .is_none_or(|p| p == b"dot"),
        "unexpected DoT ALPN"
    );
    loop {
        if *ingress.stop.borrow() {
            return Ok(());
        }
        let bytes = tokio::select! {
            biased;
            _ = ingress.stop.changed() => return Ok(()),
            result = timeout(ingress.io_timeout, tcp::read_frame(&mut stream)) => result??,
        };
        let (response, delivery) = ingress.handle_for_delivery(&bytes, peer.ip(), "dot").await;
        let Some(response) = response else {
            return Ok(());
        };
        timeout(ingress.io_timeout, async {
            tcp::write_frame(&mut stream, &response).await?;
            stream.flush().await
        })
        .await??;
        if let Some(delivery) = delivery {
            delivery.delivered();
        }
    }
}
