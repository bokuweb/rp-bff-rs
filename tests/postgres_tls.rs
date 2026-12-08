//! The Postgres client offers hybrid ML-KEM, so a server that accepts only
//! X25519MLKEM768 can complete the TLS handshake with it. The server is a stub:
//! it answers the SSLRequest with `S`, runs the TLS handshake and stops.
#![cfg(feature = "postgres")]

use std::{sync::Arc, time::Duration};

use sqlx::{
    ConnectOptions,
    postgres::{PgConnectOptions, PgSslMode},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::rustls::{
    self,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

#[tokio::test]
async fn the_postgres_client_completes_a_handshake_with_a_server_that_requires_ml_kem() {
    let certs = CertificateDer::pem_slice_iter(include_bytes!("fixtures/tls-test-leaf.pem"))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/tls-test-leaf-key.pem")).unwrap();
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut ssl_request = [0u8; 8];
        tcp.read_exact(&mut ssl_request).await.unwrap();
        tcp.write_all(b"S").await.unwrap();
        let tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        Ok::<_, String>(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
        )
    });

    let options = PgConnectOptions::new()
        .host("localhost")
        .port(port)
        .username("u")
        .ssl_mode(PgSslMode::VerifyCa)
        .ssl_root_cert_from_pem(include_bytes!("fixtures/tls-test-ca.pem").to_vec());
    // The stub speaks no Postgres after the handshake, so the connect fails.
    let _ = tokio::time::timeout(Duration::from_secs(5), options.connect()).await;

    let group = tokio::time::timeout(Duration::from_secs(5), served)
        .await
        .expect("the client never connected")
        .unwrap()
        .expect("the TLS handshake failed");
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
}
