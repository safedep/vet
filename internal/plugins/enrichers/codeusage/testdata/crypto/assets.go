package crypto

// The crypto assets of call forms that crypto.go does not have. Each want
// line states the asset of the call on its line.

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"

	"github.com/zeebo/blake3"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/sha3"
)

func Assets(key []byte) {
	sha512.Sum384(key)      // want: SHA-384 ? hash
	sha256.Sum224(key)      // want: SHA-224 ? hash
	sha512.New512_256()     // want: SHA-512/256 ? hash
	sha3.Sum512(key)        // want: SHA3-512 ? hash
	sha3.NewShake128()      // want: SHAKE128 ? hash
	blake2b.Sum256(key)     // want: BLAKE2b ? hash
	blake3.Sum256(key)      // want: BLAKE3 ? hash
	hmac.New(sha1.New, key) // want: HMAC ? mac
	hmac.Equal(key, key)
	blowfish.NewCipher(key)                     // want: Blowfish ? ?
	chacha20.NewUnauthenticatedCipher(key, key) // want: ChaCha20 ? ?
}

func Keys(bits int, priv *rsa.PrivateKey, digest []byte) {
	rsa.GenerateKey(rand.Reader, bits)                       // want: RSA ? keygen
	rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, digest) // want: RSA ? sign
	ecdh.P384().GenerateKey(rand.Reader)                     // want: ECDH P-384 ?
	dsa.GenerateParameters(nil, rand.Reader, dsa.L1024N160)  // want: DSA ? ?
}
