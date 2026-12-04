// The crypto assets of call forms that crypto.js does not have. Each want
// line states the asset of the call on its line.
const crypto = require('crypto');
import { blake3 } from '@noble/hashes/blake3';
import { blake2s } from '@noble/hashes/blake2s';

export function assets(data, key, iv, alg) {
  crypto.createHash('sha384').update(data); // want: SHA-384 ? hash
  crypto.createHash('blake2b512'); // want: BLAKE2b ? hash
  blake2s(data); // want: BLAKE2s ? hash
  blake3(data); // want: BLAKE3 ? hash
  crypto.createHmac('md5', key); // want: HMAC ? mac
  crypto.createCipheriv('des', key, iv); // want: DES ? encrypt
  crypto.createCipheriv('bf-cbc', key, iv); // want: Blowfish ? encrypt
  crypto.createCipheriv('chacha20-poly1305', key, iv); // want: ChaCha20-Poly1305 ? encrypt
  crypto.createDecipheriv('aes-128-ecb', key, iv); // want: AES 128 decrypt
  crypto.generateKeyPairSync('x25519'); // want: X25519 ? keygen
  crypto.createECDH('secp384r1'); // want: ECDH P-384 key-agree
  crypto.publicEncrypt(key, data); // want: RSA ? encrypt
}
