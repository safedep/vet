use aes_gcm::{Aes256Gcm, KeyInit};
use argon2::Argon2;
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

fn all(key: &[u8]) {
    let a = md5::compute(key); // want: MD5 ? hash
    let b = Sha1::digest(key); // want: SHA-1 ? hash
    let c = Sha256::digest(key); // want: SHA-256 ? hash
    let d = Sha512::new(); // want: SHA-512 ? hash
    let e = sha3::Sha3_256::digest(key); // want: ? ? hash
    let f = blake3::hash(key); // want: BLAKE3 ? hash
    let mac = Hmac::<Sha256>::new_from_slice(key); // want: HMAC ? mac
    let g = Aes256Gcm::new_from_slice(key); // want: AES ? ? mode=GCM
    let h = ChaCha20Poly1305::new_from_slice(key); // want: ChaCha20-Poly1305 ? ?
    let k = RsaPrivateKey::new(&mut OsRng, 2048); // want: RSA ? ?
    let s = SigningKey::generate(&mut OsRng); // want: Ed25519 ? ?
    let x = x25519_dalek::EphemeralSecret::random_from_rng(OsRng); // want: X25519 ? ?
    let p = pbkdf2::pbkdf2_hmac::<Sha256>(key, b"salt", 600_000, &mut [0u8; 32]);
    let q = bcrypt::hash("p", 12);
    let r = Argon2::default();
    let t = hkdf::Hkdf::<Sha256>::new(None, key);
    let u = rustls::ClientConfig::builder();
    let v = x509_parser::parse_x509_certificate(key);
    let w = jsonwebtoken::encode(&header, &claims, &enc);
    let n = getrandom::fill(&mut [0u8; 16]);
}
