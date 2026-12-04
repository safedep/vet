# The crypto assets of call forms that crypto.py does not have. Each want
# line states the asset of the call on its line.
import hashlib, hmac
from hashlib import sha384
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from Crypto.Cipher import AES, DES3, Blowfish, ChaCha20
import blake3


def digests(data, key, name):
    hashlib.sha384(data)  # want: SHA-384 ? hash
    hashlib.new("sha384", data)  # want: SHA-384 ? hash
    hashlib.md5(data, usedforsecurity=False)  # want: MD5 ? hash
    hashlib.blake2s(data)  # want: BLAKE2s ? hash
    blake3.blake3(data)  # want: BLAKE3 ? hash
    hmac.new(key, data, digestmod="sha1")  # want: HMAC ? mac
    hmac.digest(key, data, hashlib.md5)  # want: HMAC ? mac
    hashes.SHA3_512()  # want: SHA3-512 ? hash


def ciphers(key, mode):
    AES.new(key, AES.MODE_ECB)  # want: AES ? ?
    AES.new(key, mode)  # want: AES ? ?
    AESCCM(key)  # want: AES ? ?
    DES3.new(key, DES3.MODE_CBC)  # want: 3DES ? ?
    Blowfish.new(key, Blowfish.MODE_ECB)  # want: Blowfish ? ?
    ChaCha20.new(key=key)  # want: ChaCha20 ? ?
    algorithms.ChaCha20(key, key)  # want: ChaCha20 ? ?


from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, padding
from Crypto.PublicKey import RSA

bits = 3072


def keys(key_size):
    rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: RSA 2048 keygen
    rsa.generate_private_key(65537, bits)  # want: RSA 3072 keygen
    rsa.generate_private_key(65537, key_size)  # want: RSA ? keygen
    RSA.generate(1024)  # want: RSA 1024 keygen
    padding.OAEP(mgf=None, algorithm=hashes.SHA256(), label=None)  # want: RSA ? ?
    ec.generate_private_key(ec.SECP384R1())  # want: ECDSA P-384 keygen
    dsa.generate_private_key(key_size=1024)  # want: DSA 1024 keygen
