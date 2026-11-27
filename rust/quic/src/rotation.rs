//! Zero-downtime TLS credential rotation and X.509 CRL checks for QUIC.
//!
//! [`TlsMaterial::server_config`] builds a server configuration whose client
//! verifier checks the leaf certificate against PEM CRLs (one per trusted CA;
//! a missing or expired CRL fails closed, matching the Python reference that
//! uses OpenSSL `VERIFY_CRL_CHECK_LEAF`). [`reload_server`] swaps the server
//! certificate, trusted client CAs and CRLs for new handshakes; connections
//! that are already established keep running.
use std::{fs::File, io::{self, BufReader}, path::{Path, PathBuf}, sync::Arc};
use quinn::{crypto::rustls::QuicServerConfig, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateRevocationListDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;

fn invalid(e: impl std::fmt::Display) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, e.to_string()) }

/// Paths of one generation of server credentials.
#[derive(Debug, Clone)]
pub struct TlsMaterial {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
    pub crl: Option<PathBuf>,
}

pub fn crls(path: &Path) -> io::Result<Vec<CertificateRevocationListDer<'static>>> {
    let parsed: Vec<_> = rustls_pemfile::crls(&mut BufReader::new(File::open(path)?)).collect::<Result<_, _>>()?;
    if parsed.is_empty() { return Err(invalid("missing CRL")); }
    Ok(parsed)
}

/// Client verifier for `ca`, optionally enforcing end-entity revocation from `crl`.
pub fn client_verifier(ca: &Path, crl: Option<&Path>) -> io::Result<Arc<dyn ClientCertVerifier>> {
    let mut builder = rustls::server::WebPkiClientVerifier::builder(Arc::new(crate::roots(ca)?));
    if let Some(crl) = crl {
        builder = builder.with_crls(crls(crl)?)
            .only_check_end_entity_revocation()
            .enforce_revocation_expiration();
    }
    builder.build().map_err(invalid)
}

impl TlsMaterial {
    pub fn server_config(&self) -> io::Result<ServerConfig> {
        let verifier = client_verifier(&self.ca, self.crl.as_deref())?;
        let mut tls = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(crate::certs(&self.cert)?, crate::key(&self.key)?).map_err(invalid)?;
        tls.alpn_protocols = vec![crate::ALPN.to_vec()];
        tls.max_early_data_size = 0; // no 0-RTT for replay-sensitive commands
        let crypto = QuicServerConfig::try_from(tls).map_err(invalid)?;
        let mut server = ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(crate::transport());
        Ok(server)
    }
}

/// Build `material`'s configuration and install it for new handshakes on
/// `endpoint`. On error the previous credentials stay in service.
pub fn reload_server(endpoint: &Endpoint, material: &TlsMaterial) -> io::Result<()> {
    endpoint.set_server_config(Some(material.server_config()?));
    Ok(())
}

/// Offline check of one client certificate chain against a CA and CRL, using
/// the exact verifier the QUIC server uses. `Ok(())` means it would be accepted.
pub fn verify_client_chain(ca: &Path, crl: Option<&Path>, chain: &Path) -> io::Result<()> {
    let verifier = client_verifier(ca, crl)?;
    let chain = crate::certs(chain)?;
    verifier.verify_client_cert(&chain[0], &chain[1..], UnixTime::now())
        .map(|_| ()).map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
}
