//! WebSocket over TLS (D36): the carrier for networks that only let HTTPS out.
//!
//! libp2p's WebSocket transport brings its own TLS, but it insists on
//! certificates from public CAs. Cohort servers normally have a self-signed
//! one, and the cohort channel (§10.3) authenticates and encrypts everything
//! inside, so certificates carry no trust here. We therefore run TLS ourselves
//! on top of TCP and let libp2p speak plain WebSocket over it:
//!
//! `TCP → DNS → TLS (ours) → WebSocket (libp2p) → Noise + yamux`
//!
//! [`TlsWs`] hides this: outside, addresses are `/tls/ws`; the WebSocket
//! transport below it sees `/ws`. Plain `/ws` is not offered.

use futures::{AsyncRead, AsyncWrite};
use futures_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use futures_rustls::rustls::crypto::{aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use futures_rustls::rustls::pki_types::pem::PemObject;
use futures_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use futures_rustls::rustls::{self, ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use futures_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::{Boxed, DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::upgrade::Version;
use libp2p::core::ConnectedPoint;
use libp2p::multiaddr::Protocol;
use libp2p::{dns, identity, noise, tcp, websocket, yamux, Multiaddr, PeerId, Transport};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Accepts every certificate, but still checks that the server holds its key.
#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Clone)]
pub(crate) struct Tls {
    client: TlsConnector,
    server: TlsAcceptor,
}

impl Tls {
    /// `cert`: PEM files (chain, key). Without it, a self-signed certificate
    /// is made. It names nobody and is new at every start, so it cannot link
    /// rooms or devices.
    pub(crate) fn new(cert: Option<&(PathBuf, PathBuf)>) -> Result<Tls, String> {
        let (client, server) = Self::configs(cert)?;
        Ok(Tls { client: Arc::new(client).into(), server: Arc::new(server).into() })
    }

    fn configs(cert: Option<&(PathBuf, PathBuf)>) -> Result<(ClientConfig, ServerConfig), String> {
        let (chain, key) = match cert {
            Some((chain, key)) => {
                let certs = CertificateDer::pem_file_iter(chain)
                    .and_then(|i| i.collect::<Result<Vec<_>, _>>())
                    .map_err(|e| format!("{}: {e}", chain.display()))?;
                (certs, PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?)
            }
            None => {
                let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).map_err(err)?;
                params.distinguished_name = rcgen::DistinguishedName::new();
                params.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
                let kp = rcgen::KeyPair::generate().map_err(err)?;
                let cert = params.self_signed(&kp).map_err(err)?;
                (vec![cert.der().clone()], PrivateKeyDer::try_from(kp.serialize_der()).map_err(err)?)
            }
        };
        // Prefer X25519MLKEM768 (as browsers do), so this layer is hybrid PQ too.
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups.sort_by_key(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
        let provider = Arc::new(provider);
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(err)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider.clone())))
            .with_no_client_auth();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(err)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| format!("TLS certificate: {e}"))?;
        // What an HTTPS client that wants a WebSocket offers.
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok((client, server))
    }

    async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(self, s: S, at: ConnectedPoint) -> std::io::Result<TlsStream<S>> {
        match at {
            ConnectedPoint::Dialer { address, .. } => {
                // SNI is sent for DNS names only.
                let name = address.iter().find_map(|p| match p {
                    Protocol::Ip4(ip) => Some(ServerName::from(std::net::IpAddr::V4(ip))),
                    Protocol::Ip6(ip) => Some(ServerName::from(std::net::IpAddr::V6(ip))),
                    Protocol::Dns(h) | Protocol::Dns4(h) | Protocol::Dns6(h) => ServerName::try_from(h.to_string()).ok(),
                    _ => None,
                });
                let name = name.ok_or_else(|| std::io::Error::other("no host in address"))?;
                Ok(self.client.connect(name, s).await?.into())
            }
            ConnectedPoint::Listener { .. } => Ok(self.server.accept(s).await?.into()),
        }
    }
}

/// The complete authenticated and multiplexed transport for `/tls/ws`.
pub(crate) fn transport(key: &identity::Keypair, tls: Tls) -> Result<TlsWs, Box<dyn std::error::Error + Send + Sync>> {
    let new_tcp = || tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
    // Without a system resolver configuration, only IP addresses work.
    let base = match dns::tokio::Transport::system(new_tcp()) {
        Ok(d) => d.boxed(),
        Err(_) => new_tcp().boxed(),
    };
    let secured = base.and_then(move |s, at| tls.upgrade(s, at)).boxed();
    let mut ws = websocket::Config::new(secured);
    // A redirect would leave our TLS layer.
    ws.set_max_redirects(0);
    let inner = ws
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(key)?)
        .multiplex(yamux::Config::default())
        .map(|(peer, mux), _| (peer, StreamMuxerBox::new(mux)))
        .boxed();
    Ok(TlsWs(inner))
}

/// Translates between `/tls/ws` outside and `/ws` inside.
pub(crate) struct TlsWs(Boxed<(PeerId, StreamMuxerBox)>);

/// `…/tls/ws` or `…/wss` (optionally with `/p2p/…`) → `…/ws`.
fn to_inner(addr: &Multiaddr) -> Option<Multiaddr> {
    let mut a = addr.clone();
    let mut last = a.pop()?;
    let mut p2p = None;
    if matches!(last, Protocol::P2p(_)) {
        p2p = Some(last);
        last = a.pop()?;
    }
    let path = match last {
        Protocol::Wss(path) => path,
        Protocol::Ws(path) if matches!(a.pop(), Some(Protocol::Tls)) => path,
        _ => return None,
    };
    // Directly on TCP: this also excludes relay addresses.
    if !matches!(a.iter().last(), Some(Protocol::Tcp(_))) || a.iter().count() != 2 {
        return None;
    }
    a.push(Protocol::Ws(path));
    if let Some(p) = p2p {
        a.push(p);
    }
    Some(a)
}

/// `…/ws` → `…/tls/ws`.
fn to_outer(addr: Multiaddr) -> Multiaddr {
    let mut out = Multiaddr::empty();
    for p in addr.iter() {
        if matches!(p, Protocol::Ws(_)) {
            out.push(Protocol::Tls);
        }
        out.push(p);
    }
    out
}

type Inner = Boxed<(PeerId, StreamMuxerBox)>;

impl Transport for TlsWs {
    type Output = <Inner as Transport>::Output;
    type Error = <Inner as Transport>::Error;
    type ListenerUpgrade = <Inner as Transport>::ListenerUpgrade;
    type Dial = <Inner as Transport>::Dial;

    fn listen_on(&mut self, id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        let inner = to_inner(&addr).ok_or(TransportError::MultiaddrNotSupported(addr))?;
        self.0.listen_on(id, inner)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.0.remove_listener(id)
    }

    fn dial(&mut self, addr: Multiaddr, opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        let inner = to_inner(&addr).ok_or(TransportError::MultiaddrNotSupported(addr))?;
        self.0.dial(inner, opts)
    }

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.0).poll(cx).map(|ev| match ev {
            TransportEvent::NewAddress { listener_id, listen_addr } => {
                TransportEvent::NewAddress { listener_id, listen_addr: to_outer(listen_addr) }
            }
            TransportEvent::AddressExpired { listener_id, listen_addr } => {
                TransportEvent::AddressExpired { listener_id, listen_addr: to_outer(listen_addr) }
            }
            TransportEvent::Incoming { listener_id, upgrade, local_addr, send_back_addr } => TransportEvent::Incoming {
                listener_id,
                upgrade,
                local_addr: to_outer(local_addr),
                send_back_addr: to_outer(send_back_addr),
            },
            other => other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_is_hybrid_pq_with_a_self_signed_cert() {
        let (client, server) = Tls::configs(None).unwrap();
        let name = ServerName::try_from("files.example").unwrap();
        let mut c = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        while c.is_handshaking() || s.is_handshaking() {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            let mut r = &buf[..];
            while !r.is_empty() {
                s.read_tls(&mut r).unwrap();
                s.process_new_packets().unwrap();
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut r = &buf[..];
            while !r.is_empty() {
                c.read_tls(&mut r).unwrap();
                c.process_new_packets().unwrap();
            }
        }
        assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn address_mapping() {
        let m = |s: &str| to_inner(&s.parse().unwrap()).map(|a| a.to_string());
        assert_eq!(m("/ip4/192.0.2.1/tcp/443/tls/ws").as_deref(), Some("/ip4/192.0.2.1/tcp/443/ws"));
        assert_eq!(m("/dns/files.example/tcp/443/wss").as_deref(), Some("/dns/files.example/tcp/443/ws"));
        let p = "/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
        assert_eq!(m(&format!("/ip4/192.0.2.1/tcp/443/tls/ws{p}")), Some(format!("/ip4/192.0.2.1/tcp/443/ws{p}")));
        // Never without TLS, never other transports, never through a relay.
        assert_eq!(m("/ip4/192.0.2.1/tcp/443/ws"), None);
        assert_eq!(m("/ip4/192.0.2.1/tcp/443"), None);
        assert_eq!(m("/ip4/192.0.2.1/udp/443/quic-v1"), None);
        assert_eq!(m(&format!("/ip4/192.0.2.1/tcp/443/tls/ws{p}/p2p-circuit")), None);
        let outer = "/ip4/192.0.2.1/tcp/443/tls/ws";
        assert_eq!(to_outer(m(outer).unwrap().parse().unwrap()).to_string(), outer);
    }
}
