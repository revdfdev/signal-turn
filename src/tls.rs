// Copyright 2026 Rehan Kodekar <mkodekar@zoho.com>
// SPDX-License-Identifier: Apache-2.0

use axum::{extract::ConnectInfo, Router};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, ServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, warn};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("failed to read TLS file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("no certificates found in {0}")]
    EmptyCertChain(String),
    #[error("no private key found in {0}")]
    MissingPrivateKey(String),
    #[error("invalid TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("X25519MLKEM768 key exchange group is unavailable in crypto provider")]
    MissingPqcGroup,
}

/// Build a `rustls::ServerConfig` that prefers hybrid post-quantum `X25519MLKEM768`
/// key exchange. When `pqc_only` is true, restricts TLS to 1.3 and `X25519MLKEM768`.
pub fn build_server_config_from_der(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    pqc_only: bool,
) -> Result<Arc<ServerConfig>, TlsError> {
    let mut provider = rustls_post_quantum::provider();
    if pqc_only {
        provider
            .kx_groups
            .retain(|g| g.name() == NamedGroup::X25519MLKEM768);
        if provider.kx_groups.is_empty() {
            return Err(TlsError::MissingPqcGroup);
        }
    }

    let builder = ServerConfig::builder_with_provider(Arc::new(provider));
    let mut config = if pqc_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?
    } else {
        builder
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
    pqc_only: bool,
) -> Result<Arc<ServerConfig>, TlsError> {
    let cert_file = File::open(cert_path).map_err(|source| TlsError::Io {
        path: cert_path.display().to_string(),
        source,
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| TlsError::Io {
            path: cert_path.display().to_string(),
            source,
        })?;
    if certs.is_empty() {
        return Err(TlsError::EmptyCertChain(cert_path.display().to_string()));
    }

    let key_file = File::open(key_path).map_err(|source| TlsError::Io {
        path: key_path.display().to_string(),
        source,
    })?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|source| TlsError::Io {
            path: key_path.display().to_string(),
            source,
        })?
        .ok_or_else(|| TlsError::MissingPrivateKey(key_path.display().to_string()))?;

    build_server_config_from_der(certs, key, pqc_only)
}

pub async fn serve_tls(
    listener: TcpListener,
    router: Router,
    tls_config: Arc<ServerConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let acceptor = TlsAcceptor::from(tls_config);

    loop {
        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp_stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                warn!("TLS TCP accept error: {err}");
                continue;
            }
        };

        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let tls_stream = match tokio::time::timeout(
                TLS_HANDSHAKE_TIMEOUT,
                acceptor.accept(tcp_stream),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    debug!("TLS handshake failed from {peer_addr}: {err}");
                    return;
                }
                Err(_) => {
                    debug!("TLS handshake timed out from {peer_addr}");
                    return;
                }
            };

            let service = service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer_addr));
                router.clone().oneshot(req)
            });

            if let Err(err) = AutoBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
                .await
            {
                debug!("TLS connection error from {peer_addr}: {err}");
            }
        });
    }
}
