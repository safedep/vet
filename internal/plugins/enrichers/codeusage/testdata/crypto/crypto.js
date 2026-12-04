const crypto = require('crypto');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const tls = require('tls');
import CryptoJS from 'crypto-js';
import { SignJWT } from 'jose';

export function digests(data, key) {
  crypto.createHash('md5').update(data).digest('hex'); // want: MD5 ? hash
  crypto.createHash("sha1").update(data); // want: SHA-1 ? hash
  crypto.createHash('sha256').update(data).digest(); // want: SHA-256 ? hash
  crypto.createHash('sha512'); // want: SHA-512 ? hash
  crypto.createHmac('sha256', key).update(data).digest('hex'); // want: HMAC ? mac hash=SHA-256
  CryptoJS.SHA3(data); // want: ? ? hash
}

export async function ciphers(key, iv) {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv); // want: AES 256 encrypt mode=GCM
  crypto.createCipheriv('des-ede3-cbc', key, iv); // want: 3DES ? encrypt mode=CBC
  CryptoJS.RC4.encrypt('x', 'k'); // want: RC4 ? encrypt
  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); // want: RSA 2048 keygen
  crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); // want: EC P-256 keygen
  crypto.generateKeyPairSync('ed25519'); // want: Ed25519 ? keygen
  crypto.createECDH('prime256v1'); // want: ECDH P-256 key-agree
  crypto.pbkdf2Sync('p', 's', 100000, 32, 'sha256');
  crypto.scryptSync('p', 's', 32);
  crypto.hkdfSync('sha256', key, 's', 'i', 32);
  await bcrypt.hash('p', 12);
  crypto.randomBytes(32);
  tls.connect(443, 'example.com');
  new crypto.X509Certificate(key);
  jwt.sign({}, 'k');
  await new SignJWT({}).sign(key);
}
