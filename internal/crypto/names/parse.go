package names

import (
	"regexp"
	"strings"
)

// jcaNoMode are the JCA algorithms for which the mode of a
// transformation means nothing. "RSA/ECB/PKCS1Padding" encrypts one
// block, so its ECB is not the ECB mode of a block cipher.
var jcaNoMode = map[string]bool{"RSA": true}

// jcaDefaultECB are the block ciphers that a transformation with no mode
// and no padding gives in ECB mode with PKCS5Padding. The JDK providers
// document says that the SunJCE and SunPKCS11 providers use these
// defaults, and that ECB "is the default cipher mode":
// https://docs.oracle.com/en/java/javase/21/security/oracle-providers.html
// (Cipher Transformations). Another provider can use other defaults.
var jcaDefaultECB = map[string]bool{"AES": true, "DES": true, "3DES": true, "Blowfish": true}

// jcaAESSize is the JCA form of AES with a key size, as AES_256.
var jcaAESSize = regexp.MustCompile(`^(?i)AES_(128|192|256)$`)

// ParseJCATransformation reads a JCA Cipher transformation, as
// "AES/ECB/PKCS5Padding" or "AES_256/GCM/NoPadding". A part that is not
// known is "".
func ParseJCATransformation(s string) (algorithm, parameter, mode, padding string) {
	parts := strings.SplitN(s, "/", 3)
	if len(parts) == 2 {
		return "", "", "", ""
	}
	if m := jcaAESSize.FindStringSubmatch(parts[0]); m != nil {
		algorithm, parameter = "AES", m[1]
	} else if a, ok := Algorithm(parts[0]); ok {
		algorithm = a
	} else {
		return "", "", "", ""
	}
	if len(parts) == 1 {
		if jcaDefaultECB[algorithm] {
			return algorithm, parameter, "ECB", "PKCS5"
		}
		return algorithm, parameter, "", ""
	}
	if !jcaNoMode[algorithm] {
		mode, _ = Mode(parts[1])
	}
	padding, _ = Padding(parts[2])
	return algorithm, parameter, mode, padding
}

// jcaSignature is the JCA form <digest>with<encryption>, with the
// suffixes that name the encoding or the PSS padding.
var jcaSignature = regexp.MustCompile(`^(?i)([A-Z0-9/-]+)with([A-Z0-9]+?)(inP1363Format|andMGF1|/PSS)?$`)

// jcaSignatureAlgorithms are the algorithm names of a JCA Signature
// with no digest, in lower case. JCA names ignore the case.
var jcaSignatureAlgorithms = map[string]string{
	"rsassa-pss": "RSA",
	"ed25519":    "Ed25519",
	"ed448":      "Ed448",
	"eddsa":      "EdDSA",
}

// signers are the algorithms that a JCA Signature can name.
var signers = map[string]bool{"RSA": true, "DSA": true, "ECDSA": true}

// ParseJCASignature reads a JCA Signature algorithm, as "SHA1withRSA". The
// digest NONE gives no hash.
func ParseJCASignature(s string) (hash, algorithm string, ok bool) {
	if a, found := jcaSignatureAlgorithms[strings.ToLower(s)]; found {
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

// ParseJCAMac reads the hash of a JCA Mac algorithm, as "HmacSHA256". The
// JCA names ignore the case.
func ParseJCAMac(s string) (hash string, ok bool) {
	if len(s) <= len("hmac") || !strings.EqualFold(s[:len("hmac")], "hmac") {
		return "", false
	}
	return Hash(s[len("hmac"):])
}

// forgeCipher is a node-forge cipher name, as AES-CBC or 3DES-ECB. The
// names come from the registerAlgorithm calls of lib/aes.js and
// lib/des.js of node-forge 1.3.1.
var forgeCipher = regexp.MustCompile(`^(?i)(AES|DES|3DES)-(ECB|CBC|CFB|OFB|CTR|GCM)$`)

// ParseForgeCipher reads a node-forge cipher name, as the first argument
// of forge.cipher.createCipher. Only AES has GCM.
func ParseForgeCipher(s string) (algorithm, mode string, ok bool) {
	m := forgeCipher.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	algorithm, _ = Algorithm(m[1])
	mode, _ = Mode(m[2])
	if mode == "GCM" && algorithm != "AES" {
		return "", "", false
	}
	return algorithm, mode, true
}
