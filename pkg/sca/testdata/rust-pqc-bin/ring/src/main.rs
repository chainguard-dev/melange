//! Connects with TLS, with the provider of rustls that uses ring, which has no
//! post-quantum cryptography. The other provider is built too, and the binary
//! keeps the paths of its source files, but links none of it.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn main() {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();

    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = "localhost".try_into().unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut sock = TcpStream::connect("localhost:443").unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let mut body = Vec::new();
    tls.read_to_end(&mut body).unwrap();
    println!("{}", body.len());
}
