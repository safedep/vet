package names

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseJCATransformation(t *testing.T) {
	cases := []struct {
		in                                  string
		algorithm, parameter, mode, padding string
	}{
		{"AES/ECB/PKCS5Padding", "AES", "", "ECB", "PKCS5"},
		{"AES/GCM/NoPadding", "AES", "", "GCM", "None"},
		{"aes/cbc/pkcs5padding", "AES", "", "CBC", "PKCS5"},
		{"AES_128/ECB/NoPadding", "AES", "128", "ECB", "None"},
		{"AES_256/GCM/NoPadding", "AES", "256", "GCM", "None"},
		{"AES_512/GCM/NoPadding", "", "", "", ""},
		{"DESede/CBC/PKCS5Padding", "3DES", "", "CBC", "PKCS5"},
		{"DES/ECB/NoPadding", "DES", "", "ECB", "None"},
		{"Blowfish/CBC/PKCS5Padding", "Blowfish", "", "CBC", "PKCS5"},
		{"AES", "AES", "", "ECB", "PKCS5"},
		{"DES", "DES", "", "ECB", "PKCS5"},
		{"DESede", "3DES", "", "ECB", "PKCS5"},
		{"Blowfish", "Blowfish", "", "ECB", "PKCS5"},
		{"AES_256", "AES", "256", "ECB", "PKCS5"},
		{"RC4", "RC4", "", "", ""},
		{"ChaCha20-Poly1305", "ChaCha20-Poly1305", "", "", ""},
		{"RSA", "RSA", "", "", ""},
		{"RSA/ECB/PKCS1Padding", "RSA", "", "", "PKCS1v15"},
		{"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA", "", "", "OAEP"},
		{"RSA/ECB/OAEPWithSHA-512/256AndMGF1Padding", "RSA", "", "", "OAEP"},
		{"RSA/NONE/OAEPPadding", "RSA", "", "", "OAEP"},
		{"AES/XYZ/PKCS5Padding", "AES", "", "", "PKCS5"},
		{"PBEWithMD5AndDES", "", "", "", ""},
		{"AES/GCM", "", "", "", ""},
		{"", "", "", "", ""},
	}
	for _, c := range cases {
		a, p, m, pad := ParseJCATransformation(c.in)
		assert.Equal(t, []string{c.algorithm, c.parameter, c.mode, c.padding}, []string{a, p, m, pad}, c.in)
	}
}

func TestParseJCASignature(t *testing.T) {
	cases := []struct {
		in              string
		hash, algorithm string
		ok              bool
	}{
		{"SHA1withRSA", "SHA-1", "RSA", true},
		{"SHA256withRSA", "SHA-256", "RSA", true},
		{"sha256WithRSAEncryption", "", "", false},
		{"SHA256withECDSA", "SHA-256", "ECDSA", true},
		{"SHA384withECDSAinP1363Format", "SHA-384", "ECDSA", true},
		{"SHA256withRSA/PSS", "SHA-256", "RSA", true},
		{"SHA256withRSAandMGF1", "SHA-256", "RSA", true},
		{"MD5withRSA", "MD5", "RSA", true},
		{"SHA3-256withECDSA", "SHA3-256", "ECDSA", true},
		{"SHA1withDSA", "SHA-1", "DSA", true},
		{"NONEwithRSA", "", "RSA", true},
		{"Ed25519", "", "Ed25519", true},
		{"EdDSA", "", "EdDSA", true},
		{"ed25519", "", "Ed25519", true},
		{"rsassa-pss", "", "RSA", true},
		{"RSASSA-PSS", "", "RSA", true},
		{"SHA1withFOO", "", "", false},
		{"SHAXwithRSA", "", "", false},
		{"AES", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		h, a, ok := ParseJCASignature(c.in)
		assert.Equal(t, c.ok, ok, c.in)
		assert.Equal(t, []string{c.hash, c.algorithm}, []string{h, a}, c.in)
	}
}

func TestParseOpenSSLCipher(t *testing.T) {
	cases := []struct {
		in                         string
		algorithm, parameter, mode string
		ok                         bool
	}{
		{"aes-256-gcm", "AES", "256", "GCM", true},
		{"AES-128-CBC", "AES", "128", "CBC", true},
		{"aes-192-ecb", "AES", "192", "ECB", true},
		{"aes-128-cfb8", "AES", "128", "CFB8", true},
		{"aes-256-xts", "AES", "256", "XTS", true},
		{"id-aes128-GCM", "AES", "128", "GCM", true},
		{"aes256", "AES", "256", "CBC", true},
		{"aes-512-cbc", "", "", "", false},
		{"aes-256-cbc-hmac-sha256", "", "", "", false},
		{"des", "DES", "", "CBC", true},
		{"des-ecb", "DES", "", "ECB", true},
		{"des-ede3-cbc", "3DES", "", "CBC", true},
		{"des-ede3", "3DES", "", "ECB", true},
		{"des3", "3DES", "", "CBC", true},
		{"bf-cbc", "Blowfish", "", "CBC", true},
		{"blowfish", "Blowfish", "", "CBC", true},
		{"bf", "Blowfish", "", "CBC", true},
		{"rc4", "RC4", "", "", true},
		{"rc4-40", "RC4", "40", "", true},
		{"chacha20", "ChaCha20", "", "", true},
		{"chacha20-poly1305", "ChaCha20-Poly1305", "", "", true},
		{"camellia-128-cbc", "", "", "", false},
		{"", "", "", "", false},
	}
	for _, c := range cases {
		a, p, m, ok := ParseOpenSSLCipher(c.in)
		assert.Equal(t, c.ok, ok, c.in)
		assert.Equal(t, []string{c.algorithm, c.parameter, c.mode}, []string{a, p, m}, c.in)
	}
}

func TestParseJCAMac(t *testing.T) {
	cases := []struct {
		in, hash string
		ok       bool
	}{
		{"HmacSHA256", "SHA-256", true},
		{"HmacSHA1", "SHA-1", true},
		{"hmacsha256", "SHA-256", true},
		{"HMACSHA512", "SHA-512", true},
		{"HmacMD5", "MD5", true},
		{"HmacSHA512/256", "SHA-512/256", true},
		{"HmacSHA3-256", "SHA3-256", true},
		{"HmacFOO", "", false},
		{"SHA256", "", false},
		{"Hmac", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		h, ok := ParseJCAMac(c.in)
		assert.Equal(t, c.ok, ok, c.in)
		assert.Equal(t, c.hash, h, c.in)
	}
}

func TestParseForgeCipher(t *testing.T) {
	cases := []struct {
		in              string
		algorithm, mode string
		ok              bool
	}{
		{"AES-CBC", "AES", "CBC", true},
		{"AES-GCM", "AES", "GCM", true},
		{"aes-ecb", "AES", "ECB", true},
		{"3DES-CBC", "3DES", "CBC", true},
		{"DES-ECB", "DES", "ECB", true},
		{"DES-CTR", "DES", "CTR", true},
		{"3DES-GCM", "", "", false},
		{"AES-XTS", "", "", false},
		{"RC2-CBC", "", "", false},
		{"AES", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		a, m, ok := ParseForgeCipher(c.in)
		assert.Equal(t, c.ok, ok, c.in)
		assert.Equal(t, []string{c.algorithm, c.mode}, []string{a, m}, c.in)
	}
}
