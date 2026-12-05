// The crypto assets of call forms that crypto.rs does not have. Each want
// line states the asset of the call on its line.
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use p384::ecdsa::SigningKey;
use rand_core::OsRng;

fn all(key: &[u8]) {
    let s = SigningKey::random(&mut OsRng); // want: ECDSA P-384 ?
    let c = ChaCha20Poly1305::new_from_slice(key); // want: ChaCha20-Poly1305 ? ?
    let x = XChaCha20Poly1305::new_from_slice(key); // want: XChaCha20-Poly1305 ? ?
}
