//! The reference host accepts enterprise client certificates on a dedicated
//! listener. Only a completed TLS handshake can populate the peer extension.
use crate::composition_config::{IntegrationMtlsConfig, IntegrationOAuthConfig};
use axum::{body::Body, extract::ConnectInfo, response::IntoResponse, Extension, Router};
use embedded_idp_core::access::integration_oauth::VerifiedMutualTlsPeer;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use rustls::{
    pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use sha2::{Digest, Sha256};
use std::{io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use tokio_rustls::TlsAcceptor;

pub(crate) struct IntegrationMtlsListener {
    bind_addr: std::net::SocketAddr,
    tls: TlsAcceptor,
    token_path: String,
    discovery_path: String,
}

impl IntegrationMtlsListener {
    pub(crate) fn new(
        oauth: &IntegrationOAuthConfig,
        settings: &IntegrationMtlsConfig,
    ) -> Result<Self, String> {
        let load = |path: &str| {
            std::fs::read(path).map_err(|_| "unable to load integration mTLS material".to_owned())
        };
        let certificate = CertificateDer::from(load(&settings.certificate_der_file)?);
        let private_key = PrivateKeyDer::try_from(load(&settings.key_der_file)?)
            .map_err(|_| "invalid integration mTLS server key")?;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(load(&settings.client_ca_der_file)?))
            .map_err(|_| "invalid integration mTLS client CA")?;
        let crypto = Arc::new(rustls::crypto::ring::default_provider());
        let mut verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto.clone());
        if let Some(path) = &settings.client_crl_der_file {
            verifier = verifier.with_crls([CertificateRevocationListDer::from(load(path)?)]);
        }
        let verifier = verifier
            .build()
            .map_err(|_| "invalid integration mTLS trust configuration")?;
        let mut config = ServerConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .map_err(|_| "invalid integration mTLS protocol configuration")?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![certificate], private_key)
            .map_err(|_| "invalid integration mTLS server identity")?;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        let metadata = oauth.metadata()?;
        Ok(Self {
            bind_addr: settings.bind_addr,
            tls: TlsAcceptor::from(Arc::new(config)),
            token_path: metadata.token_path,
            discovery_path: metadata.discovery_path,
        })
    }

    pub(crate) async fn serve(
        self,
        router: Router,
        mut stop: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let listener = TcpListener::bind(self.bind_addr).await?;
        let mut connections = JoinSet::new();
        while !*stop.borrow() {
            tokio::select! {
                _ = stop.changed() => break,
                _ = connections.join_next(), if !connections.is_empty() => {},
                result = listener.accept(), if connections.len() < 256 => {
                    let (stream,address) = result?;
                    let tls = self.tls.clone();
                    let app = router.clone();
                    let token = self.token_path.clone();
                    let discovery = self.discovery_path.clone();
                    let mut stopping = stop.clone();
                    connections.spawn(async move {
                        let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(5),tls.accept(stream)).await else { return; };
                        let Some(leaf) = stream.get_ref().1.peer_certificates().and_then(|chain|chain.first()) else { return; };
                        let Ok(certificate) = webpki::EndEntityCert::try_from(leaf) else { return; };
                        let dns_names: Vec<String> = certificate.valid_dns_names().filter(|name|!name.contains('*')).map(str::to_owned).collect();
                        if dns_names.is_empty() { return; }
                        let fingerprint = format!("{:x}",Sha256::digest(leaf.as_ref()));
                        let app = app.layer(Extension(VerifiedMutualTlsPeer {certificate_sha256:fingerprint,dns_names}))
                            .layer(Extension(ConnectInfo(address)))
                            .layer(axum::middleware::from_fn(move |request:axum::http::Request<Body>,next:axum::middleware::Next| {
                                let allowed = matches!(request.uri().path(),"/integration/v1/decisions"|"/integration/v1/userinfo"|"/integration/v2/userinfo")
                                    || request.uri().path() == token || request.uri().path() == discovery;
                                async move {
                                    if allowed { next.run(request).await }
                                    else { axum::http::StatusCode::NOT_FOUND.into_response() }
                                }
                            }));
                        let mut builder = Builder::new(TokioExecutor::new()).http1_only();
                        builder.http1().keep_alive(false);
                        let connection = builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
                        tokio::pin!(connection);
                        tokio::select! {
                            _ = &mut connection => {},
                            _ = stopping.changed() => {
                                connection.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(Duration::from_secs(5),&mut connection).await;
                            }
                        }
                    });
                }
            }
        }
        connections.shutdown().await;
        Ok(())
    }
}
