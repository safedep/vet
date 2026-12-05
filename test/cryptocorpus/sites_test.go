//go:build cryptocorpus

package cryptocorpus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/crypto/names"
	"github.com/safedep/vet/v2/report"
)

// site is one labelled slot of test/callargs/sites.json in safedep/code.
type site struct {
	Lang   string `json:"lang"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Callee string `json:"callee"`
	Method string `json:"method"`
	Slot   struct {
		Kind  string `json:"kind"`
		Index int    `json:"index"`
		Name  string `json:"name"`
	} `json:"slot"`
	Want string `json:"want"`
}

func readSites(t *testing.T) []site {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(codeDir(t), "test", "callargs", "sites.json"))
	require.NoError(t, err)
	var out []site
	require.NoError(t, json.Unmarshal(data, &out))
	return out
}

// facts are the asset fields that a slot gives. An empty field is not
// compared.
type facts struct{ algorithm, parameter, hash, mode string }

// outcome of one slot.
const (
	outRight   = "right"
	outWrong   = "wrong"
	outUnknown = "unknown"
	outNoAsset = "no-asset"
	// outOutOfScope is a slot that no crypto block of vet reads.
	outOutOfScope = "out-of-scope"
	// outNoName is a slot in scope whose wanted value has no canonical
	// name in internal/crypto/names, as md4 or getattr.
	outNoName = "no-name"
)

// expect maps a slot to the facts that a crypto block of vet reads from
// it. ok is false for a slot that no block reads. A wanted value with no
// canonical name gives empty facts. No block reads the slots of the pyca
// Cipher call: vet reads the algorithm from the call of algorithms.AES and
// no mode. paramiko RSAKey.generate has no crypto block.
func expect(s site) (facts, bool) {
	want := strings.Trim(s.Want, `"'`)
	callee := s.Callee
	is := func(suffixes ...string) bool {
		for _, x := range suffixes {
			if callee == x || strings.HasSuffix(callee, "."+x) {
				return true
			}
		}
		return false
	}
	slot := func(kind string, index int, name string) bool {
		return s.Slot.Kind == kind && s.Slot.Index == index && s.Slot.Name == name
	}
	switch s.Lang {
	case "go":
		switch {
		case is("ecdsa.GenerateKey") && slot("pos", 0, ""):
			return curve(want), true
		case is("rsa.GenerateKey") && slot("pos", 1, ""):
			return bits(want), true
		}
	case "python":
		switch {
		case is("rsa.generate_private_key") && (slot("kw", 1, "key_size") || slot("pos", 1, "")):
			return bits(want), true
		case is("ec.generate_private_key") && slot("pos", 0, ""):
			return curve(want), true
		case is("hmac.new") && (slot("pos", 2, "") || slot("kw", 2, "digestmod")):
			return hash(want), true
		}
	case "js":
		switch {
		case is("generateKeyPairSync", "generateKeyPair") && slot("prop", 1, "modulusLength"):
			return bits(want), true
		case is("generateKeyPairSync", "generateKeyPair") && slot("prop", 1, "namedCurve"):
			return curve(want), true
		case is("createHash") && slot("pos", 0, ""):
			a, _ := names.Algorithm(want)
			return facts{algorithm: a}, true
		case is("createHmac") && slot("pos", 0, ""):
			return hash(want), true
		case is("createCipheriv") && slot("pos", 0, ""):
			a, p, m, ok := names.ParseOpenSSLCipher(want)
			if !ok {
				return facts{}, true
			}
			return facts{algorithm: a, parameter: p, mode: m}, true
		}
	case "java":
		if !slot("pos", 0, "") {
			return facts{}, false
		}
		switch {
		case is("MessageDigest.getInstance", "KeyPairGenerator.getInstance", "KeyFactory.getInstance"):
			a, _ := names.Algorithm(want)
			return facts{algorithm: a}, true
		case is("Signature.getInstance"):
			h, a, ok := names.ParseJCASignature(want)
			if !ok {
				return facts{}, true
			}
			return facts{algorithm: a, hash: h}, true
		case is("Cipher.getInstance"):
			a, p, m, _ := names.ParseJCATransformation(want)
			return facts{algorithm: a, parameter: p, mode: m}, true
		case is("Mac.getInstance", "KeyGenerator.getInstance"):
			if h, ok := names.ParseJCAMac(want); ok {
				return facts{algorithm: "HMAC", hash: h}, true
			}
			a, _ := names.Algorithm(want)
			return facts{algorithm: a}, true
		}
	}
	return facts{}, false
}

func curve(want string) facts {
	c, _ := names.Curve(want)
	return facts{parameter: c}
}

func bits(want string) facts {
	if _, err := strconv.Atoi(want); err != nil {
		return facts{}
	}
	return facts{parameter: want}
}

func hash(want string) facts {
	h, _ := names.Hash(want)
	return facts{hash: h}
}

// judgeSlot compares the wanted facts with the assets of the call at the
// line of the slot. A slot is right when one asset has each wanted fact,
// wrong when an asset has another value for a wanted fact, else unknown.
func judgeSlot(want facts, assets []*report.CryptoAsset) string {
	if len(assets) == 0 {
		return outNoAsset
	}
	wrong := false
	for _, a := range assets {
		got := facts{algorithm: a.Algorithm, parameter: a.Parameter, hash: a.Hash, mode: a.Mode}
		switch compare(want, got) {
		case outRight:
			return outRight
		case outWrong:
			wrong = true
		}
	}
	if wrong {
		return outWrong
	}
	return outUnknown
}

func compare(want, got facts) string {
	pairs := [][2]string{{want.algorithm, got.algorithm}, {want.parameter, got.parameter}, {want.hash, got.hash}, {want.mode, got.mode}}
	out := outRight
	for _, p := range pairs {
		switch {
		case p[0] == "" || p[0] == p[1]:
		case p[1] != "":
			return outWrong
		default:
			out = outUnknown
		}
	}
	return out
}

// calleeMethod is the last name of an occurrence callee, as GenerateKey
// for crypto//ecdsa//GenerateKey.
func calleeMethod(callee string) string {
	i := strings.LastIndexAny(callee, "/.")
	return callee[i+1:]
}
