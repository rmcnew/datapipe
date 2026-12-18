//! TLS cryptography provider configuration for `datapipe`.
//!
//! `datapipe` uses [`rustls`] with the [`aws-lc-rs`](https://github.com/aws/aws-lc-rs)
//! cryptography backend. The provider returned by [`post_quantum_crypto_provider`]
//! prefers hybrid post-quantum key exchange (`X25519MLKEM768`, then
//! `SECP256R1MLKEM768`) and falls back to classical elliptic-curve key exchange
//! for peers that don't support ML-KEM yet.
//!
//! Every TLS and HTTPS component in `datapipe` (TLS readers and writers, TLS
//! listeners, and the HTTPS reader and writer) uses the process-wide default
//! rustls provider, which [`install_default_crypto_provider`] sets up and
//! [`default_crypto_provider`] returns for explicit-provider config builders.

use log::debug;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use std::sync::Arc;

/// Key exchange groups offered by `datapipe`, in order of preference.
///
/// Hybrid post-quantum groups come first, so TLS 1.3 peers that support ML-KEM
/// negotiate a key exchange that resists "harvest now, decrypt later" attacks.
/// Classical groups follow so `datapipe` still works with peers that don't
/// support post-quantum key exchange (including TLS 1.2 peers).
///
/// # Examples
///
/// ```
/// use datapipe::crypto_provider::POST_QUANTUM_KX_GROUPS;
/// use rustls::NamedGroup;
///
/// assert_eq!(POST_QUANTUM_KX_GROUPS[0].name(), NamedGroup::X25519MLKEM768);
/// ```
pub static POST_QUANTUM_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// Builds the `aws-lc-rs` rustls [`CryptoProvider`] used by `datapipe`.
///
/// The provider uses the `aws-lc-rs` defaults for cipher suites and signature
/// verification algorithms, with its key exchange groups replaced by
/// [`POST_QUANTUM_KX_GROUPS`].
///
/// Use this to build TLS configurations with an explicit provider instead of
/// relying on the process-wide default.
///
/// # Examples
///
/// ```
/// use datapipe::crypto_provider::post_quantum_crypto_provider;
/// use rustls::ClientConfig;
/// use std::sync::Arc;
///
/// # fn main() -> Result<(), rustls::Error> {
/// let config = ClientConfig::builder_with_provider(Arc::new(post_quantum_crypto_provider()))
///     .with_safe_default_protocol_versions()?
///     .with_root_certificates(rustls::RootCertStore::empty())
///     .with_no_client_auth();
/// # let _ = config;
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn post_quantum_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: POST_QUANTUM_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// Installs [`post_quantum_crypto_provider`] as the process-wide default rustls
/// provider.
///
/// Safe to call more than once. If a default provider is already installed
/// (by an earlier call, or by an application embedding `datapipe` that chose
/// its own provider), it is left in place.
///
/// Returns `true` if this call installed the provider, or `false` if a default
/// provider already existed.
///
/// # Examples
///
/// ```
/// use datapipe::crypto_provider::install_default_crypto_provider;
///
/// install_default_crypto_provider();
/// assert!(rustls::crypto::CryptoProvider::get_default().is_some());
/// ```
pub fn install_default_crypto_provider() -> bool {
    if post_quantum_crypto_provider().install_default().is_ok() {
        debug!("Installed aws-lc-rs rustls crypto provider with post-quantum key exchange");
        true
    } else {
        debug!("A rustls crypto provider is already installed; keeping it");
        false
    }
}

/// Returns the process-wide default rustls [`CryptoProvider`], installing
/// [`post_quantum_crypto_provider`] first if no default exists yet.
///
/// Pass the result to `ClientConfig::builder_with_provider`,
/// `ServerConfig::builder_with_provider`, or
/// `WebPkiClientVerifier::builder_with_provider` to build TLS configurations
/// with an explicit provider. This keeps any provider an embedding application
/// installed, the same way [`install_default_crypto_provider`] does.
///
/// # Examples
///
/// ```
/// use datapipe::crypto_provider::default_crypto_provider;
/// use rustls::ClientConfig;
///
/// # fn main() -> Result<(), rustls::Error> {
/// let config = ClientConfig::builder_with_provider(default_crypto_provider())
///     .with_safe_default_protocol_versions()?
///     .with_root_certificates(rustls::RootCertStore::empty())
///     .with_no_client_auth();
/// # let _ = config;
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn default_crypto_provider() -> Arc<CryptoProvider> {
    if let Some(provider) = CryptoProvider::get_default() {
        return Arc::clone(provider);
    }
    let _ = install_default_crypto_provider();
    // `get_default` only returns `None` here if installation failed and no
    // other provider was installed concurrently; fall back to a fresh instance.
    CryptoProvider::get_default()
        .map_or_else(|| Arc::new(post_quantum_crypto_provider()), Arc::clone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{
        ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    };
    use std::sync::Arc;

    #[test]
    fn provider_prefers_hybrid_post_quantum_groups() {
        let provider = post_quantum_crypto_provider();
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        assert!(
            provider
                .kx_groups
                .iter()
                .all(|g| g.usable_for_version(rustls::ProtocolVersion::TLSv1_3))
        );
    }

    #[test]
    fn install_default_is_idempotent() {
        let _ = install_default_crypto_provider();
        assert!(!install_default_crypto_provider());
        assert!(CryptoProvider::get_default().is_some());
    }

    /// Moves TLS records between client and server until neither side has
    /// anything left to send.
    fn complete_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf)?;
            }
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                server.read_tls(&mut slice)?;
            }
            server.process_new_packets()?;

            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf)?;
            }
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                client.read_tls(&mut slice)?;
            }
            client.process_new_packets()?;
        }
        Err("TLS handshake did not complete".into())
    }

    #[test]
    fn handshake_negotiates_x25519mlkem768() -> Result<(), Box<dyn std::error::Error>> {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_string()])?;
        let cert_der: CertificateDer<'static> = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

        let provider = Arc::new(post_quantum_crypto_provider());
        let server_config = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)?;

        let mut roots = RootCertStore::empty();
        roots.add(cert_der)?;
        let client_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let mut client =
            ClientConnection::new(Arc::new(client_config), ServerName::try_from("localhost")?)?;
        let mut server = ServerConnection::new(Arc::new(server_config))?;
        complete_handshake(&mut client, &mut server)?;

        let negotiated = client
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        assert_eq!(negotiated, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        Ok(())
    }
}
