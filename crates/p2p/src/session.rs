//! Hybrid post-quantum TLS sessions over authenticated onion streams.
//!
//! The onion's Ed25519 public identity is pinned as an RFC 7250 raw public key.
//! TLS `CertificateVerify` proves possession of that key; it is never accepted
//! merely because a peer supplied a self-signed certificate. The signing key is
//! the node's network identity, entirely separate from capsule or wallet keys.
//! This preserves server authentication only: incoming callers remain anonymous
//! until the existing application-level address-verification rules establish
//! otherwise. Ed25519 authentication itself is not post-quantum.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ClientConfig, DigitallySignedStruct, NamedGroup, ServerConfig, SignatureScheme};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tor_hscrypto::pk::{HsIdKey, HsIdKeypair};

use crate::address::NetAddr;
use crate::transport::Stream;
use crate::{Error, Result};

const ALPN: &[u8] = b"kryptos-p2p/1";
const SERVER_SIGNATURE_CONTEXT: &[u8; 34] = b"TLS 1.3, server CertificateVerify\0";
// RFC 8410 SubjectPublicKeyInfo prefix for a 32-byte Ed25519 public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn spki(public_key: [u8; 32]) -> Vec<u8> {
    let mut encoded = ED25519_SPKI_PREFIX.to_vec();
    encoded.extend_from_slice(&public_key);
    encoded
}

fn provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    // No classical-only fallback, including on HelloRetryRequest.
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

fn secure_error(error: impl std::fmt::Display) -> Error {
    Error::SecureSession(error.to_string())
}

#[derive(Debug)]
struct OnionVerifier {
    expected_spki: Vec<u8>,
    expected_hostname: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for OnionVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let correct_name = matches!(server_name, ServerName::DnsName(name)
            if name.as_ref() == self.expected_hostname);
        if !correct_name || !intermediates.is_empty() || end_entity.as_ref() != self.expected_spki {
            return Err(rustls::Error::General(
                "TLS raw public key does not match the destination onion identity".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::General(
                "onion authentication requires Ed25519".into(),
            ));
        }
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct OnionSigningKey {
    key: Arc<HsIdKeypair>,
    public_spki: Vec<u8>,
}

impl SigningKey for OnionSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(OnionSigner(Arc::clone(&self.key))) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.public_spki.as_slice()))
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ED25519
    }
}

#[derive(Debug)]
struct OnionSigner(Arc<HsIdKeypair>);

impl Signer for OnionSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        // Rustls supplies the RFC 8446 CertificateVerify context and transcript.
        // Do not expose this network-identity signer as an arbitrary signing API.
        if !message.starts_with(&[0x20; 64])
            || message.get(64..98) != Some(SERVER_SIGNATURE_CONTEXT.as_slice())
            || !matches!(message.len(), 130 | 146)
        {
            return Err(rustls::Error::General(
                "onion identity only signs TLS 1.3 server CertificateVerify".into(),
            ));
        }
        Ok(self.0.as_ref().as_ref().sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

fn client_config(expected_key: [u8; 32], provider: Arc<CryptoProvider>) -> Result<ClientConfig> {
    let verifier = Arc::new(OnionVerifier {
        expected_spki: spki(expected_key),
        expected_hostname: NetAddr::TorV3(expected_key).to_string(),
        provider: Arc::clone(&provider),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(secure_error)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.enable_sni = false;
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

pub(crate) fn server_config(key: Arc<HsIdKeypair>) -> Result<Arc<ServerConfig>> {
    let public_key = *HsIdKey::from(key.as_ref()).id().as_ref();
    let public_spki = spki(public_key);
    let certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(public_spki.clone())],
        Arc::new(OnionSigningKey { key, public_spki }),
    ));
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(secure_error)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(certified)));
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(config))
}

fn validate_negotiated(state: &rustls::CommonState) -> Result<()> {
    if state.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || state
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name)
            != Some(NamedGroup::X25519MLKEM768)
        || state.alpn_protocol() != Some(ALPN)
        || !matches!(
            state.negotiated_cipher_suite().map(|suite| suite.suite()),
            Some(
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            )
        )
    {
        return Err(secure_error(
            "required hybrid TLS 1.3/ALPN was not negotiated",
        ));
    }
    Ok(())
}

pub(crate) async fn connect(
    stream: Stream,
    expected_key: [u8; 32],
    timeout: Duration,
) -> Result<Stream> {
    let hostname = NetAddr::TorV3(expected_key).to_string();
    let name = ServerName::try_from(hostname).map_err(secure_error)?;
    let connector = TlsConnector::from(Arc::new(client_config(expected_key, provider())?));
    let connected = tokio::time::timeout(timeout, connector.connect(name, stream))
        .await
        .map_err(|_| Error::HandshakeTimeout)?
        .map_err(secure_error)?;
    validate_negotiated(connected.get_ref().1)?;
    Ok(Stream::Secure(Box::new(tokio_rustls::TlsStream::Client(
        connected,
    ))))
}

pub(crate) async fn accept(
    stream: Stream,
    config: Arc<ServerConfig>,
    timeout: Duration,
) -> Result<Stream> {
    let accepted = tokio::time::timeout(timeout, TlsAcceptor::from(config).accept(stream))
        .await
        .map_err(|_| Error::HandshakeTimeout)?
        .map_err(secure_error)?;
    validate_negotiated(accepted.get_ref().1)?;
    Ok(Stream::Secure(Box::new(tokio_rustls::TlsStream::Server(
        accepted,
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tor_llcrypto::pk::ed25519;

    const DEADLINE: Duration = Duration::from_secs(5);

    fn identity(seed: u8) -> (Arc<HsIdKeypair>, [u8; 32]) {
        let ordinary = ed25519::Keypair::from_bytes(&[seed; 32]);
        let key = Arc::new(HsIdKeypair::from(ed25519::ExpandedKeypair::from(&ordinary)));
        let public = *HsIdKey::from(key.as_ref()).id().as_ref();
        (key, public)
    }

    async fn pair() -> (Stream, Stream) {
        let (key, public) = identity(31);
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connect(Stream::Memory(client), public, DEADLINE),
            accept(
                Stream::Memory(server),
                server_config(key).unwrap(),
                DEADLINE
            ),
        );
        (client.unwrap(), server.unwrap())
    }

    #[test]
    fn onion_signer_rejects_arbitrary_messages_and_client_context() {
        let (key, _) = identity(30);
        let signer = OnionSigner(key);
        assert!(signer.sign(b"arbitrary application message").is_err());
        let mut client_message = vec![0x20; 64];
        client_message.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
        client_message.extend_from_slice(&[0; 32]);
        assert!(signer.sign(&client_message).is_err());
    }

    #[tokio::test]
    async fn hybrid_session_transfers_both_directions_and_closes_cleanly() {
        let (mut client, mut server) = pair().await;
        for endpoint in [&client, &server] {
            let Stream::Secure(tls) = endpoint else {
                panic!("secure stream required")
            };
            let state = tls.get_ref().1;
            assert_eq!(
                state.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                state.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::X25519MLKEM768
            );
            assert_eq!(state.alpn_protocol(), Some(ALPN));
            assert!(matches!(
                state.negotiated_cipher_suite().unwrap().suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                    | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            ));
            assert_eq!(state.handshake_kind(), Some(rustls::HandshakeKind::Full));
        }
        client.write_all(b"request").await.unwrap();
        client.flush().await.unwrap();
        let mut received = [0; 7];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"request");
        server.write_all(b"response").await.unwrap();
        server.flush().await.unwrap();
        let mut received = [0; 8];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"response");
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn destination_onion_key_is_pinned() {
        let (key, _) = identity(32);
        let (_, wrong_public) = identity(33);
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connect(Stream::Memory(client), wrong_public, DEADLINE),
            accept(
                Stream::Memory(server),
                server_config(key).unwrap(),
                DEADLINE
            ),
        );
        assert!(matches!(client, Err(Error::SecureSession(_))));
        assert!(server.is_err());
    }

    #[tokio::test]
    async fn both_256_bit_aeads_complete_authenticated_hybrid_handshakes() {
        for suite in [
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let (key, public) = identity(42);
            let mut selected = aws_lc_rs::default_provider();
            selected.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
            selected.cipher_suites = vec![suite];
            let config = client_config(public, Arc::new(selected)).unwrap();
            let connector = TlsConnector::from(Arc::new(config));
            let name = ServerName::try_from(NetAddr::TorV3(public).to_string()).unwrap();
            let (client, server) = tokio::io::duplex(64 * 1024);
            let (client, server) = tokio::join!(
                connector.connect(name, Stream::Memory(client)),
                accept(
                    Stream::Memory(server),
                    server_config(key).unwrap(),
                    DEADLINE
                ),
            );
            let client = client.unwrap();
            validate_negotiated(client.get_ref().1).unwrap();
            assert_eq!(
                client
                    .get_ref()
                    .1
                    .negotiated_cipher_suite()
                    .unwrap()
                    .suite(),
                suite.suite()
            );
            assert!(server.is_ok());
        }
    }

    #[tokio::test]
    async fn pinned_public_key_alone_does_not_authenticate_without_its_signature() {
        let (_, expected_public) = identity(34);
        let (wrong_key, _) = identity(35);
        let mut config = server_config(Arc::clone(&wrong_key)).unwrap();
        let fake = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(spki(expected_public))],
            Arc::new(OnionSigningKey {
                key: wrong_key,
                public_spki: spki(expected_public),
            }),
        ));
        Arc::make_mut(&mut config).cert_resolver =
            Arc::new(AlwaysResolvesServerRawPublicKeys::new(fake));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connect(Stream::Memory(client), expected_public, DEADLINE),
            accept(Stream::Memory(server), config, DEADLINE),
        );
        assert!(matches!(client, Err(Error::SecureSession(_))));
        assert!(server.is_err());
    }

    #[tokio::test]
    async fn absent_or_wrong_alpn_cannot_produce_an_application_stream() {
        for protocols in [Vec::new(), vec![b"other-protocol".to_vec()]] {
            let (key, public) = identity(36);
            let mut config = server_config(key).unwrap();
            Arc::make_mut(&mut config).alpn_protocols = protocols;
            let (client, server) = tokio::io::duplex(64 * 1024);
            let (client, server) = tokio::join!(
                connect(Stream::Memory(client), public, DEADLINE),
                accept(Stream::Memory(server), config, DEADLINE),
            );
            assert!(client.is_err());
            assert!(server.is_err());
        }
    }

    #[tokio::test]
    async fn classical_only_client_is_rejected_without_downgrade() {
        let (key, public) = identity(37);
        let mut classical = aws_lc_rs::default_provider();
        classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let client_config = client_config(public, Arc::new(classical)).unwrap();
        let connector = TlsConnector::from(Arc::new(client_config));
        let name = ServerName::try_from(NetAddr::TorV3(public).to_string()).unwrap();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connector.connect(name, Stream::Memory(client)),
            accept(
                Stream::Memory(server),
                server_config(key).unwrap(),
                DEADLINE
            ),
        );
        assert!(client.is_err());
        assert!(matches!(server, Err(Error::SecureSession(_))));
    }

    #[tokio::test]
    async fn aes128_only_client_is_rejected_without_cipher_downgrade() {
        let (key, public) = identity(41);
        let mut weaker = aws_lc_rs::default_provider();
        weaker.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        weaker.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let config = client_config(public, Arc::new(weaker)).unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let name = ServerName::try_from(NetAddr::TorV3(public).to_string()).unwrap();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connector.connect(name, Stream::Memory(client)),
            accept(
                Stream::Memory(server),
                server_config(key).unwrap(),
                DEADLINE
            ),
        );
        assert!(client.is_err());
        assert!(matches!(server, Err(Error::SecureSession(_))));
    }

    #[tokio::test]
    async fn plaintext_legacy_peer_is_rejected() {
        let (key, _) = identity(38);
        let (mut legacy, server) = tokio::io::duplex(64 * 1024);
        legacy.write_all(b"legacy-peer-protocol-v1").await.unwrap();
        let result = accept(
            Stream::Memory(server),
            server_config(key).unwrap(),
            DEADLINE,
        )
        .await;
        assert!(matches!(result, Err(Error::SecureSession(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_handshakes_expire_in_both_directions() {
        let (key, public) = identity(39);
        let (client, _silent_server) = tokio::io::duplex(64 * 1024);
        assert!(matches!(
            connect(Stream::Memory(client), public, DEADLINE).await,
            Err(Error::HandshakeTimeout)
        ));
        let (_silent_client, server) = tokio::io::duplex(64 * 1024);
        assert!(matches!(
            accept(
                Stream::Memory(server),
                server_config(key).unwrap(),
                DEADLINE
            )
            .await,
            Err(Error::HandshakeTimeout)
        ));
    }

    #[tokio::test]
    async fn application_bytes_are_encrypted_and_modified_records_are_rejected() {
        let (key, public) = identity(40);
        let (client, proxy_client) = tokio::io::duplex(64 * 1024);
        let (proxy_server, server) = tokio::io::duplex(64 * 1024);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let tamper = Arc::new(AtomicBool::new(false));
        let (mut client_read, mut client_write) = tokio::io::split(proxy_client);
        let (mut server_read, mut server_write) = tokio::io::split(proxy_server);
        let recorder = Arc::clone(&captured);
        let flag = Arc::clone(&tamper);
        let to_server = tokio::spawn(async move {
            loop {
                let mut header = [0; 5];
                if client_read.read_exact(&mut header).await.is_err() {
                    break;
                }
                let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                let mut payload = vec![0; length];
                if client_read.read_exact(&mut payload).await.is_err() {
                    break;
                }
                recorder.lock().unwrap().extend_from_slice(&payload);
                if flag.swap(false, Ordering::SeqCst) && !payload.is_empty() {
                    payload[length - 1] ^= 1;
                }
                if server_write.write_all(&header).await.is_err() {
                    break;
                }
                if server_write.write_all(&payload).await.is_err() {
                    break;
                }
                if server_write.flush().await.is_err() {
                    break;
                }
            }
        });
        let to_client = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
        });
        let (client, server) = tokio::join!(
            connect(Stream::Memory(client), public, DEADLINE),
            accept(
                Stream::Memory(server),
                server_config(key).unwrap(),
                DEADLINE
            ),
        );
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        let secret = b"application payload must not appear on the Tor byte stream";
        client.write_all(secret).await.unwrap();
        client.flush().await.unwrap();
        let mut received = vec![0; secret.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, secret);
        assert!(!captured
            .lock()
            .unwrap()
            .windows(secret.len())
            .any(|window| window == secret));
        tamper.store(true, Ordering::SeqCst);
        client.write_all(b"tamper this record").await.unwrap();
        client.flush().await.unwrap();
        let error = tokio::time::timeout(DEADLINE, server.read(&mut [0; 64]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        to_server.abort();
        to_client.abort();
    }
}
