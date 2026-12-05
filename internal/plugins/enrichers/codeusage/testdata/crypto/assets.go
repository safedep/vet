package crypto

// The crypto assets of call forms that crypto.go does not have. Each want
// line states the asset of the call on its line.

import (
	"crypto"
	"crypto/cipher"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	_ "crypto/md5" // want: none
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	stdsha3 "crypto/sha3"
	"crypto/sha512"
	"crypto/x509"

	"github.com/emmansun/gmsm/sm4"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/zeebo/blake3"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/sha3"
)

func Assets(key []byte) {
	sha512.Sum384(key)                          // want: SHA-384 ? hash
	sha256.Sum224(key)                          // want: SHA-224 ? hash
	sha512.New512_256()                         // want: SHA-512/256 ? hash
	sha3.Sum512(key)                            // want: SHA3-512 ? hash
	sha3.NewShake128()                          // want: SHAKE128 ? hash
	blake2b.Sum256(key)                         // want: BLAKE2b ? hash
	blake3.Sum256(key)                          // want: BLAKE3 ? hash
	hmac.New(sha1.New, key)                     // want: HMAC ? mac hash=SHA-1
	hmac.Equal(key, key)                        // want: none
	blowfish.NewCipher(key)                     // want: Blowfish ? ?
	chacha20.NewUnauthenticatedCipher(key, key) // want: ChaCha20 ? ?
}

func Keys(bits int, priv *rsa.PrivateKey, digest []byte) {
	rsa.GenerateKey(rand.Reader, bits)                       // want: RSA ? keygen
	rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, digest) // want: RSA ? sign hash=SHA-1 padding=PKCS1v15
	ecdh.P384().GenerateKey(rand.Reader)                     // want: ECDH P-384 ?
	dsa.GenerateParameters(nil, rand.Reader, dsa.L1024N160)  // want: DSA ? ?
}

func More(key []byte, priv *rsa.PrivateKey, pub *rsa.PublicKey, epriv *ecdsa.PrivateKey, epub *ecdsa.PublicKey, digest []byte) {
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, nil)    // want: RSA ? sign hash=SHA-256 padding=PSS
	rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, digest, nil) // want: RSA ? decrypt hash=SHA-256 padding=OAEP
	rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, digest, nil)    // want: RSA ? encrypt hash=SHA-1 padding=OAEP
	rsa.VerifyPKCS1v15(pub, crypto.SHA384, digest, digest)        // want: RSA ? verify hash=SHA-384 padding=PKCS1v15
	rsa.VerifyPSS(pub, crypto.SHA512, digest, digest, nil)        // want: RSA ? verify hash=SHA-512 padding=PSS
	ecdsa.SignASN1(rand.Reader, epriv, digest)                    // want: ECDSA ? sign
	ecdsa.VerifyASN1(epub, digest, digest)                        // want: ECDSA ? verify
	ecdsa.Verify(epub, digest, nil, nil)                          // want: ECDSA ? verify
	ed25519.Sign(nil, digest)                                     // want: Ed25519 ? sign
	ed25519.Verify(nil, digest, digest)                           // want: Ed25519 ? verify
	elliptic.P256()                                               // want: none
	elliptic.GenerateKey(elliptic.P384(), rand.Reader)            // want: EC P-384 keygen
	elliptic.P256().ScalarMult(nil, nil, nil)                     // want: EC P-256 ?
	stdsha3.NewSHAKE128()                                         // want: SHAKE128 ? hash
	stdsha3.SumSHAKE256(key, 32)                                  // want: SHAKE256 ? hash
	chacha20poly1305.NewX(key)                                    // want: XChaCha20-Poly1305 ? ?
	b, _ := sm4.NewCipher(key)
	cipher.NewGCM(b) // want: ? ? ? mode=GCM
}

// CA makes the key of a CA certificate, so the key is a root key.
func CA() *x509.Certificate {
	rsa.GenerateKey(rand.Reader, 2048)   // want: RSA 2048 keygen root
	return &x509.Certificate{IsCA: true} // want: none
}
