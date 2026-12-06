# The hash descriptors of pyca, as hashes.SHA1(). A descriptor that is an
# argument of a crypto call names the hash of that call, and gives no asset
# of its own. Each want line states the assets of the calls on its line.
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, padding
from Cryptodome.Cipher import AES


def mac(key):
    hmac.HMAC(key, hashes.SHA1())  # want: HMAC ? mac hash=SHA-1


def enc(pub, msg):
    return pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None))  # want: RSA ? ? hash=SHA-1 padding=OAEP


def ecb(key, data):
    return AES.new(key, AES.MODE_ECB).encrypt(data)  # want: AES ? ? mode=ECB


def more(key):
    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA1(), label=None)  # want: RSA ? ? hash=SHA-1 padding=OAEP
    padding.PSS(mgf=padding.MGF1(hashes.SHA1()), salt_length=32)  # want: RSA ? ? padding=PSS
    ec.ECDSA(hashes.SHA256())  # want: ECDSA ? ? hash=SHA-256
    hashes.Hash(hashes.SHA1())  # want: SHA-1 ? hash
    hashes.SHA512()  # want: SHA-512 ? hash
