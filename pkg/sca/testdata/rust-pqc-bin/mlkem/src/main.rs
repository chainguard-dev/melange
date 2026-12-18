//! Runs ML-KEM without TLS.

use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};

fn main() {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sent) = ek.encapsulate();
    let received = dk.decapsulate(&ct);
    assert_eq!(sent, received);
}
