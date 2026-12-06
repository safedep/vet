// The crypto assets of call forms that crypto.js does not have. Each want
// line states the asset of the call on its line.
const crypto = require('crypto');
import { blake3 } from '@noble/hashes/blake3';
import { blake2s } from '@noble/hashes/blake2s';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import forge from 'node-forge';
const EC = require('elliptic').ec;
const ncrypto = require('node:crypto');
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';

export function assets(data, key, iv, alg) {
  crypto.createHash('sha384').update(data); // want: SHA-384 ? hash
  crypto.createHash('blake2b512'); // want: BLAKE2b ? hash
  crypto.createHash('md4'); // want: MD4 ? hash
  blake2s(data); // want: BLAKE2s ? hash
  blake3(data); // want: BLAKE3 ? hash
  crypto.createHmac('md5', key); // want: HMAC ? mac hash=MD5
  ncrypto.createHmac('sha512', key); // want: HMAC ? mac hash=SHA-512
  hmac(sha256, key, data); // want: HMAC ? mac hash=SHA-256
  crypto.createCipheriv('des', key, iv); // want: DES ? encrypt mode=CBC
  crypto.createCipheriv('bf-cbc', key, iv); // want: Blowfish ? encrypt mode=CBC
  crypto.createCipheriv('chacha20-poly1305', key, iv); // want: ChaCha20-Poly1305 ? encrypt
  crypto.createDecipheriv('aes-128-ecb', key, iv); // want: AES 128 decrypt mode=ECB
  crypto.generateKeyPairSync('x25519'); // want: X25519 ? keygen
  crypto.createECDH('secp384r1'); // want: ECDH P-384 key-agree
  crypto.publicEncrypt(key, data); // want: RSA ? encrypt
}

export function more(alg, key, iv, options) {
  crypto.createHash(alg); // want: ? ? hash
  crypto.createCipheriv(alg, key, iv); // want: ? ? encrypt
  crypto.createHash(options.hashAlgo || 'sha256'); // want: ? ? hash
  xchacha20poly1305(key, iv); // want: XChaCha20-Poly1305 ? ?
  crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' }); // want: EC secp256k1 keygen
  forge.cipher.createCipher('3DES-CBC', key); // want: 3DES ? ? mode=CBC
  new EC('secp256k1'); // want: EC secp256k1 ?
}
