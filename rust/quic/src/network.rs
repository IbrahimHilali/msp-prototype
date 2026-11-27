//! Explicit, opt-in non-loopback QUIC deployment (experimental, simulation only).
//!
//! [`crate::listen`], [`crate::client_endpoint`] and [`crate::connect`] stay
//! loopback-only. Leaving the host requires a [`NetworkScope`]: an explicit
//! allowlist of remote networks. The scoped functions here then enforce:
//!
//! * the listener binds one concrete address (never `0.0.0.0`/`::`, never multicast);
//! * remote peers outside the allowlist are refused before any TLS work;
//! * a peer's source address must be validated with a QUIC Retry round trip
//!   before it is admitted, so a spoofed UDP source cannot pass the allowlist;
//! * connection migration is disabled, so an admitted peer cannot move to an
//!   address that was never checked.
//!
//! The allowlist is defence in depth only. Authentication and authorization
//! still come solely from mutual TLS and certificate-bound capabilities.
use std::{io, net::{IpAddr, SocketAddr}};
use quinn::{ClientConfig, Connection, Endpoint, Incoming, ServerConfig};
use crate::{invalid, HANDSHAKE_TIMEOUT};

fn denied(message: &str) -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, message) }

/// A remote network `address/prefix`, e.g. `10.20.0.0/16` or `fd00::/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr { network: IpAddr, prefix: u8 }

impl Cidr {
    pub fn new(address: IpAddr, prefix: u8) -> io::Result<Self> {
        let bits = if address.is_ipv4() { 32 } else { 128 };
        if prefix > bits { return Err(invalid("prefix longer than address")); }
        // A catch-all network is never an allowlist.
        if prefix == 0 { return Err(denied("a /0 network allows every peer")); }
        if address.is_unspecified() || address.is_multicast() {
            return Err(denied("unspecified or multicast network"));
        }
        let network = mask(address, prefix);
        if network != address { return Err(invalid("host bits set in network address")); }
        Ok(Self { network, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // IPv4-mapped IPv6 peers (dual-stack sockets) are compared as IPv4.
        let ip = match ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4), v4 => v4 };
        ip.is_ipv4() == self.network.is_ipv4() && mask(ip, self.prefix) == self.network
    }
}

impl std::str::FromStr for Cidr {
    type Err = io::Error;
    fn from_str(text: &str) -> io::Result<Self> {
        let (address, prefix) = text.split_once('/').ok_or_else(|| invalid("expected address/prefix"))?;
        Cidr::new(address.parse().map_err(invalid)?, prefix.parse().map_err(invalid)?)
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let m = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) };
            IpAddr::V4((u32::from(v4) & m).into())
        }
        IpAddr::V6(v6) => {
            let m = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) };
            IpAddr::V6((u128::from(v6) & m).into())
        }
    }
}

/// Which remote peers a QUIC endpoint may talk to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkScope { allowed: Vec<Cidr> }

impl NetworkScope {
    /// The default: loopback peers only.
    pub fn loopback() -> Self { Self { allowed: Vec::new() } }

    /// Loopback plus the listed remote networks (at least one).
    pub fn allow(networks: impl IntoIterator<Item = Cidr>) -> io::Result<Self> {
        let allowed: Vec<Cidr> = networks.into_iter().collect();
        if allowed.is_empty() { return Err(invalid("at least one network required")); }
        Ok(Self { allowed })
    }

    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = match ip { IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4), v4 => v4 };
        ip.is_loopback() || self.allowed.iter().any(|c| c.contains(ip))
    }
}

fn check_bind(address: SocketAddr) -> io::Result<()> {
    let ip = address.ip();
    if ip.is_unspecified() { return Err(denied("bind one concrete address, not a wildcard")); }
    if ip.is_multicast() { return Err(denied("multicast bind not allowed")); }
    Ok(())
}

/// Listen on one concrete address. Use [`admit`] on every incoming connection.
pub fn listen_scoped(address: SocketAddr, mut config: ServerConfig, scope: &NetworkScope) -> io::Result<Endpoint> {
    check_bind(address)?;
    if !address.ip().is_loopback() && scope == &NetworkScope::loopback() {
        return Err(denied("non-loopback listener requires an explicit network scope"));
    }
    config.migration(false);
    Endpoint::server(config, address)
}

/// What [`admit`] did with an incoming connection attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Admission { Refused, RetrySent }

/// Admit an incoming connection only from an allowed, address-validated peer.
///
/// Out-of-scope peers are refused. A peer whose source address is not yet
/// validated is sent a QUIC Retry; its retried attempt arrives as a new
/// `Incoming` and is admitted then. Loopback peers skip the Retry.
pub fn admit(incoming: Incoming, scope: &NetworkScope) -> Result<Incoming, Admission> {
    let remote = incoming.remote_address().ip();
    if !scope.permits(remote) {
        incoming.refuse();
        return Err(Admission::Refused);
    }
    if !remote.is_loopback() && !incoming.remote_address_validated() {
        return match incoming.retry() {
            Ok(()) => Err(Admission::RetrySent),
            Err(error) => { error.into_incoming().refuse(); Err(Admission::Refused) }
        };
    }
    Ok(incoming)
}

/// Client endpoint bound to one concrete local address.
pub fn client_endpoint_scoped(bind: SocketAddr, config: ClientConfig) -> io::Result<Endpoint> {
    if bind.ip().is_multicast() { return Err(denied("multicast bind not allowed")); }
    let mut endpoint = Endpoint::client(bind)?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

/// Connect to a server inside `scope`; the server certificate must match `hostname`.
pub async fn connect_scoped(endpoint: &Endpoint, remote: SocketAddr, hostname: &str,
                            scope: &NetworkScope) -> io::Result<Connection> {
    if remote.ip().is_unspecified() || remote.ip().is_multicast() || !scope.permits(remote.ip()) {
        return Err(denied("remote outside the configured network scope"));
    }
    let connecting = endpoint.connect(remote, hostname).map_err(invalid)?;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await.map_err(invalid)?.map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing_and_matching() {
        let net: Cidr = "10.20.0.0/16".parse().unwrap();
        assert!(net.contains("10.20.3.4".parse().unwrap()));
        assert!(!net.contains("10.21.0.1".parse().unwrap()));
        assert!(net.contains("::ffff:10.20.0.9".parse().unwrap()));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(!v6.contains("10.20.3.4".parse().unwrap()));
        for bad in ["0.0.0.0/0", "::/0", "10.0.0.1/8", "10.0.0.0/33", "224.0.0.0/4", "10.0.0.0", "x/8"] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn scope_defaults_to_loopback() {
        let scope = NetworkScope::loopback();
        assert!(scope.permits("127.0.0.1".parse().unwrap()));
        assert!(scope.permits("::1".parse().unwrap()));
        assert!(!scope.permits("192.0.2.1".parse().unwrap()));
        assert!(NetworkScope::allow([]).is_err());
        let lan = NetworkScope::allow(["192.0.2.0/24".parse().unwrap()]).unwrap();
        assert!(lan.permits("192.0.2.1".parse().unwrap()));
        assert!(!lan.permits("198.51.100.1".parse().unwrap()));
    }

    #[test]
    fn wildcard_and_multicast_binds_refused() {
        for address in ["0.0.0.0:0", "[::]:0", "239.1.1.1:0"] {
            assert!(check_bind(address.parse().unwrap()).is_err(), "{address}");
        }
        assert!(check_bind("192.0.2.1:0".parse().unwrap()).is_ok());
    }
}
