import hashlib, hmac, secrets, ssl
import bcrypt, jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, x25519
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography import x509
from Crypto.Cipher import DES, ARC4
from argon2 import PasswordHasher


def digests(data, key):
    hashlib.md5(data)  # want: MD5 ? hash
    hashlib.new("sha1", data)  # want: SHA-1 ? hash
    hashlib.sha256(data)  # want: SHA-256 ? hash
    hashlib.sha512(data)  # want: SHA-512 ? hash
    hashlib.sha3_256(data)  # want: SHA3-256 ? hash
    hashlib.blake2b(data)  # want: BLAKE2b ? hash
    hmac.new(key, data, hashlib.sha256)  # want: HMAC ? mac hash=SHA-256
    hashlib.scrypt(data, salt=key, n=16384, r=8, p=1)


def ciphers(key):
    AESGCM(key)  # want: AES ? ? mode=GCM
    ChaCha20Poly1305(key)  # want: ChaCha20-Poly1305 ? ?
    DES.new(key, DES.MODE_ECB)  # want: DES ? ? mode=ECB
    ARC4.new(key)  # want: RC4 ? ?
    rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: RSA 2048 keygen
    ec.generate_private_key(ec.SECP256R1())  # want: EC P-256 keygen
    ed25519.Ed25519PrivateKey.generate()  # want: Ed25519 ? keygen
    x25519.X25519PrivateKey.generate()  # want: X25519 ? keygen
    PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=key, iterations=600000)  # want: SHA-256 ? hash
    HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"x")  # want: SHA-256 ? hash
    bcrypt.hashpw(key, bcrypt.gensalt())
    PasswordHasher().hash("x")
    secrets.token_bytes(32)
    ssl.create_default_context()
    x509.load_pem_x509_certificate(key)
    jwt.encode({}, key, algorithm="HS256")
