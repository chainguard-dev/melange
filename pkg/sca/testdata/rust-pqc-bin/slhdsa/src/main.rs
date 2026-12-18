//! Runs SLH-DSA.

use signature::{Keypair, RandomizedSigner, Verifier};
use slh_dsa::{Shake128f, SigningKey};

fn main() {
    let mut rng = rand::rng();
    let sk = SigningKey::<Shake128f>::new(&mut rng);
    let msg = b"post-quantum";
    let sig = sk.sign_with_rng(&mut rng, msg);
    sk.verifying_key().verify(msg, &sig).unwrap();
}
