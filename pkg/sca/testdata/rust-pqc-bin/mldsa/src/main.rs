//! Runs ML-DSA without TLS.

use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey, Verifier};

fn main() {
    let sk = SigningKey::<MlDsa65>::generate();
    let msg = b"post-quantum";
    let sig = sk.sign(msg);
    sk.verifying_key().verify(msg, &sig).unwrap();
}
