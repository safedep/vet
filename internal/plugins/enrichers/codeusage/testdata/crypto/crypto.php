<?php
namespace App\Security;

use Firebase\JWT\JWT;
use phpseclib3\Crypt\RSA;
use phpseclib3\Net\SSH2;

class Vault
{
    public function all(string $data, string $key, string $iv): void
    {
        md5($data); // want: MD5 ? hash
        sha1($data); // want: SHA-1 ? hash
        hash('sha256', $data); // want: SHA-256 ? hash
        hash("sha512", $data); // want: SHA-512 ? hash
        hash('sha3-256', $data); // want: SHA3-256 ? hash
        hash_hmac('sha256', $data, $key); // want: HMAC ? mac hash=SHA-256
        openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv); // want: AES 256 encrypt mode=GCM
        openssl_encrypt($data, "des-ede3-cbc", $key, 0, $iv); // want: 3DES ? encrypt mode=CBC
        sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($data, '', $iv, $key); // want: XChaCha20-Poly1305 ? encrypt
        RSA::createKey(2048); // want: RSA ? ?
        sodium_crypto_sign_keypair(); // want: Ed25519 ? ?
        hash_pbkdf2('sha256', $data, $key, 100000);
        password_hash($data, PASSWORD_DEFAULT);
        sodium_crypto_pwhash_str($data, 4, 1 << 26);
        hash_hkdf('sha256', $key);
        random_bytes(32);
        openssl_x509_read($data);
        new SSH2('example.com');
        JWT::encode([], $key, 'HS256');
    }
}
