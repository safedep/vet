package names

import (
	"regexp"
	"strings"
)

// jcaNoMode are the JCA algorithms for which the mode of a
// transformation means nothing. "RSA/ECB/PKCS1Padding" encrypts one
// block, so its ECB is not the ECB mode of a block cipher.
var jcaNoMode = map[string]bool{"RSA": true}

// ParseJCATransformation reads a JCA Cipher transformation, as
// "AES/ECB/PKCS5Padding". A part that is not known is "". A transformation
// with no mode, as "AES", gives no mode: the default mode belongs to the
// provider, and vet does not know the provider.
func ParseJCATransformation(s string) (algorithm, mode, padding string) {
	parts := strings.Split(s, "/")
	if len(parts) != 1 && len(parts) != 3 {
		return "", "", ""
	}
	algorithm, ok := Algorithm(parts[0])
	if !ok {
		return "", "", ""
	}
	if len(parts) == 1 {
		return algorithm, "", ""
	}
	if !jcaNoMode[algorithm] {
		mode, _ = Mode(parts[1])
	}
	padding, _ = Padding(parts[2])
	return algorithm, mode, padding
}

// jcaSignature is the JCA form <digest>with<encryption>, with the
// suffixes that name the encoding or the PSS padding.
var jcaSignature = regexp.MustCompile(`^(?i)([A-Z0-9/-]+)with([A-Z0-9]+?)(inP1363Format|andMGF1|/PSS)?$`)

// jcaSignatureAlgorithms are the algorithm names of a JCA Signature
// with no digest.
var jcaSignatureAlgorithms = map[string]string{
	"RSASSA-PSS": "RSA",
	"Ed25519":    "Ed25519",
	"Ed448":      "Ed448",
	"EdDSA":      "EdDSA",
}

// signers are the algorithms that a JCA Signature can name.
var signers = map[string]bool{"RSA": true, "DSA": true, "ECDSA": true}

// ParseJCASignature reads a JCA Signature algorithm, as "SHA1withRSA". The
// digest NONE gives no hash.
func ParseJCASignature(s string) (hash, algorithm string, ok bool) {
	if a, found := jcaSignatureAlgorithms[s]; found {
		return "", a, true
	}
	m := jcaSignature.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	algorithm, ok = Algorithm(m[2])
	if !ok || !signers[algorithm] {
		return "", "", false
	}
	if strings.EqualFold(m[1], "NONE") {
		return "", algorithm, true
	}
	if hash, ok = Hash(m[1]); !ok {
		return "", "", false
	}
	return hash, algorithm, true
}

// openSSLAES is an OpenSSL AES cipher name with its key size and mode, as
// aes-256-gcm or id-aes128-GCM.
var openSSLAES = regexp.MustCompile(`^(?:aes-(128|192|256)-|id-aes(128|192|256)-)(ecb|cbc|cfb|cfb1|cfb8|ofb|ctr|gcm|ccm|ocb|xts)$`)

type openSSLCipher struct{ algorithm, parameter, mode string }

// openSSLCiphers are the OpenSSL names and aliases of the ciphers that vet
// names, from openssl list -cipher-algorithms (OpenSSL 3.0).
var openSSLCiphers = map[string]openSSLCipher{
	"aes128":            {"AES", "128", "CBC"},
	"aes192":            {"AES", "192", "CBC"},
	"aes256":            {"AES", "256", "CBC"},
	"des":               {"DES", "", "CBC"},
	"des-cbc":           {"DES", "", "CBC"},
	"des-cfb":           {"DES", "", "CFB"},
	"des-cfb1":          {"DES", "", "CFB1"},
	"des-cfb8":          {"DES", "", "CFB8"},
	"des-ecb":           {"DES", "", "ECB"},
	"des-ofb":           {"DES", "", "OFB"},
	"des-ede":           {"3DES", "", "ECB"},
	"des-ede-ecb":       {"3DES", "", "ECB"},
	"des-ede-cbc":       {"3DES", "", "CBC"},
	"des-ede-cfb":       {"3DES", "", "CFB"},
	"des-ede-ofb":       {"3DES", "", "OFB"},
	"des-ede3":          {"3DES", "", "ECB"},
	"des-ede3-ecb":      {"3DES", "", "ECB"},
	"des-ede3-cbc":      {"3DES", "", "CBC"},
	"des-ede3-cfb":      {"3DES", "", "CFB"},
	"des-ede3-cfb1":     {"3DES", "", "CFB1"},
	"des-ede3-cfb8":     {"3DES", "", "CFB8"},
	"des-ede3-ofb":      {"3DES", "", "OFB"},
	"des3":              {"3DES", "", "CBC"},
	"bf":                {"Blowfish", "", "CBC"},
	"blowfish":          {"Blowfish", "", "CBC"},
	"bf-cbc":            {"Blowfish", "", "CBC"},
	"bf-cfb":            {"Blowfish", "", "CFB"},
	"bf-ecb":            {"Blowfish", "", "ECB"},
	"bf-ofb":            {"Blowfish", "", "OFB"},
	"rc4":               {"RC4", "", ""},
	"rc4-40":            {"RC4", "40", ""},
	"chacha20":          {"ChaCha20", "", ""},
	"chacha20-poly1305": {"ChaCha20-Poly1305", "", ""},
}

// ParseOpenSSLCipher reads an OpenSSL cipher name, as "aes-256-gcm", the
// form of the Node createCipheriv algorithm.
func ParseOpenSSLCipher(s string) (algorithm, parameter, mode string, ok bool) {
	s = strings.ToLower(s)
	if m := openSSLAES.FindStringSubmatch(s); m != nil {
		mode, _ = Mode(m[3])
		return "AES", m[1] + m[2], mode, true
	}
	c, ok := openSSLCiphers[s]
	return c.algorithm, c.parameter, c.mode, ok
}
