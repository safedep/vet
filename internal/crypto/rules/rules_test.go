package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/internal/crypto/names"
	"github.com/safedep/vet/v2/internal/golden"
)

const (
	nist = "nist-ir-8547"
	nsa  = "nsa-2026-12"
)

type judgeCase struct {
	name    string
	use     Use
	profile string
	status  Status
	rule    string
	fix     string
	// deprecated and disallowed are the wanted dates, when the case
	// checks them. noDates checks that the verdict has no date.
	deprecated, disallowed int
	noDates                bool
}

var judgeCases = []judgeCase{
	{name: "MD5", use: Use{Algorithm: "MD5", Operation: "hash"}, profile: nist, status: Broken, rule: "classical/md5", fix: "Use SHA-256 for integrity. Use Argon2id or scrypt for passwords."},
	{name: "MD5 under nsa", use: Use{Algorithm: "MD5", Operation: "hash"}, profile: nsa, status: Broken, rule: "classical/md5"},
	{name: "SHA-1 hash", use: Use{Algorithm: "SHA-1", Operation: "hash"}, profile: nist, status: Broken, rule: "classical/sha1"},
	{name: "HMAC with SHA-1", use: Use{Algorithm: "HMAC", Hash: "SHA-1", Operation: "mac"}, profile: nist, status: Acceptable, rule: "ir8547/hmac", disallowed: 2030},
	{name: "SHA1withRSA sign", use: Use{Algorithm: "RSA", Hash: "SHA-1", Operation: "sign"}, profile: nist, status: Broken, rule: "classical/sha1-signature", fix: "Sign with SHA-256 or a stronger hash.", noDates: true},
	{name: "SHA1withRSA verify is legacy use", use: Use{Algorithm: "RSA", Hash: "SHA-1", Operation: "verify"}, profile: nist, status: NotApproved, rule: "classical/sha1-verify"},
	{name: "HMAC with MD5", use: Use{Algorithm: "HMAC", Hash: "MD5", Operation: "mac"}, profile: nist, status: NotApproved, rule: "classical/hmac-md5", fix: "Use HMAC with SHA-256."},
	{name: "HMAC with an unknown hash", use: Use{Algorithm: "HMAC", Operation: "mac"}, profile: nist, status: Unknown},
	{name: "HMAC with SHA-256", use: Use{Algorithm: "HMAC", Hash: "SHA-256", Operation: "mac"}, profile: nist, status: Acceptable, rule: "ir8547/hmac", noDates: true},
	{name: "SHA-224", use: Use{Algorithm: "SHA-224", Operation: "hash"}, profile: nist, status: Acceptable, rule: "ir8547/hash-224", disallowed: 2030},
	{name: "SHA3-224", use: Use{Algorithm: "SHA3-224", Operation: "hash"}, profile: nist, status: Acceptable, rule: "ir8547/hash-224", disallowed: 2030},
	{name: "ECDSA P-192", use: Use{Algorithm: "ECDSA", Parameter: "P-192", Operation: "sign"}, profile: nist, status: Broken, rule: "classical/ec-short", noDates: true},
	{name: "ECDH P-192", use: Use{Algorithm: "ECDH", Parameter: "P-192", Operation: "key-agree"}, profile: nsa, status: Broken, rule: "classical/ec-short", noDates: true},
	{name: "DH 1024", use: Use{Algorithm: "DH", Parameter: "1024", KeyBits: 1024, Operation: "key-agree"}, profile: nist, status: Broken, rule: "classical/dh-short", noDates: true},
	{name: "MD5withRSA verify", use: Use{Algorithm: "RSA", Hash: "MD5", Operation: "verify"}, profile: nist, status: Broken, rule: "classical/md5-signature"},
	{name: "RSA 1024", use: Use{Algorithm: "RSA", Parameter: "1024", KeyBits: 1024, Operation: "keygen"}, profile: nist, status: Broken, rule: "classical/rsa-short", noDates: true},
	{name: "RSA 2048", use: Use{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "keygen"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/rsa", deprecated: 2030, disallowed: 2035},
	{name: "RSA 2048 sign fix", use: Use{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "sign"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/rsa", fix: "Use ML-DSA-65."},
	{name: "RSA with no parameter", use: Use{Algorithm: "RSA", Operation: "sign"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/rsa"},
	{name: "RSA key bits from the parameter", use: Use{Algorithm: "RSA", Parameter: "1024"}, profile: nist, status: Broken, rule: "classical/rsa-short"},
	{name: "ECDSA P-256 nist", use: Use{Algorithm: "ECDSA", Parameter: "P-256", Operation: "sign"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/ecdsa", deprecated: 2030, disallowed: 2035},
	{name: "ECDSA P-256 nsa", use: Use{Algorithm: "ECDSA", Parameter: "P-256", Operation: "sign"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/curves-signature", fix: "Use ML-DSA-87. Until then, use ECDSA with P-384."},
	{name: "ECDH P-256 nsa fix", use: Use{Algorithm: "ECDH", Parameter: "P-256", Operation: "key-agree"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/curves-key-agree", fix: "Use ML-KEM-1024. For a hybrid key exchange in TLS 1.3, follow RFC 10024."},
	{name: "ECDH P-256 keygen nsa fix", use: Use{Algorithm: "ECDH", Parameter: "P-256", Operation: "keygen"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/curves-key-agree", fix: "Use ML-KEM-1024. For a hybrid key exchange in TLS 1.3, follow RFC 10024."},
	{name: "ECDH Curve25519 nsa", use: Use{Algorithm: "ECDH", Parameter: "Curve25519", Operation: "key-agree"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/curves-key-agree"},
	{name: "ECDSA key size is not a curve", use: Use{Algorithm: "ECDSA", Parameter: "384", Operation: "keygen"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/ecdsa"},
	{name: "RSA 2048 encrypt nsa fix", use: Use{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "encrypt"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/rsa", fix: "Use ML-KEM-1024."},
	{name: "ECDSA P-384 nsa fix", use: Use{Algorithm: "ECDSA", Parameter: "P-384", Operation: "sign"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/ecdsa", fix: "Use ML-DSA-87."},
	{name: "ECDSA P-384 nist", use: Use{Algorithm: "ECDSA", Parameter: "P-384", Operation: "sign"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/ecdsa"},
	{name: "ECDSA P-384 nsa", use: Use{Algorithm: "ECDSA", Parameter: "P-384", Operation: "sign"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/ecdsa"},
	{name: "ECDSA no curve nist", use: Use{Algorithm: "ECDSA", Operation: "keygen"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/ecdsa"},
	{name: "ECDSA no curve nsa", use: Use{Algorithm: "ECDSA", Operation: "keygen"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/ecdsa"},
	{name: "Ed25519 nist", use: Use{Algorithm: "Ed25519", Operation: "sign"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/eddsa"},
	{name: "Ed25519 nsa", use: Use{Algorithm: "Ed25519", Operation: "sign"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/eddsa"},
	{name: "X25519 nist", use: Use{Algorithm: "X25519", Operation: "key-agree"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/x25519"},
	{name: "X25519 nsa", use: Use{Algorithm: "X25519", Operation: "key-agree"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/curves-key-agree"},
	{name: "RSA 2048 root key nsa", use: Use{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "keygen", Root: true}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/root-rsa"},
	{name: "RSA 2048 root key nist", use: Use{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "keygen", Root: true}, profile: nist, status: QuantumVulnerable, rule: "ir8547/rsa"},
	{name: "RSA 2048 key nsa", use: Use{Algorithm: "RSA", Parameter: "2048", KeyBits: 2048, Operation: "keygen"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/rsa"},
	{name: "RSA 3072 root key nsa", use: Use{Algorithm: "RSA", Parameter: "3072", KeyBits: 3072, Operation: "keygen", Root: true}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/rsa"},
	{name: "RSA root key of unknown size nsa", use: Use{Algorithm: "RSA", Operation: "keygen", Root: true}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/rsa"},
	{name: "DSA nist", use: Use{Algorithm: "DSA", Operation: "sign"}, profile: nist, status: NotApproved, rule: "classical/dsa"},
	{name: "DSA nsa", use: Use{Algorithm: "DSA", Operation: "sign"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/dsa", fix: "Use ML-DSA-87. Until then, use ECDSA with P-384."},
	{name: "DH 2048 nsa", use: Use{Algorithm: "DH", Parameter: "2048", KeyBits: 2048, Operation: "key-agree"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/dh-modulus"},
	{name: "DH 3072 nsa", use: Use{Algorithm: "DH", Parameter: "3072", KeyBits: 3072, Operation: "key-agree"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/dh"},
	{name: "DH 2048 nist", use: Use{Algorithm: "DH", Parameter: "2048", KeyBits: 2048, Operation: "key-agree"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/dh"},
	{name: "AES", use: Use{Algorithm: "AES", Operation: "encrypt"}, profile: nist, status: Acceptable, rule: "ir8547/aes"},
	{name: "AES ECB", use: Use{Algorithm: "AES", Mode: "ECB", Operation: "encrypt"}, profile: nist, status: Broken, rule: "classical/ecb", fix: "Use GCM."},
	{name: "AES nsa", use: Use{Algorithm: "AES", Parameter: "128", KeyBits: 128, Operation: "encrypt"}, profile: nsa, status: Acceptable, rule: "ir8547/aes"},
	{name: "SHA-256", use: Use{Algorithm: "SHA-256", Operation: "hash"}, profile: nist, status: Acceptable, rule: "ir8547/sha2"},
	{name: "SHA-256 nsa", use: Use{Algorithm: "SHA-256", Operation: "hash"}, profile: nsa, status: Acceptable, rule: "ir8547/sha2"},
	{name: "SHA3-256", use: Use{Algorithm: "SHA3-256", Operation: "hash"}, profile: nist, status: Acceptable, rule: "ir8547/sha3"},
	{name: "DES", use: Use{Algorithm: "DES", Operation: "encrypt"}, profile: nist, status: Broken, rule: "classical/des"},
	{name: "3DES CBC", use: Use{Algorithm: "3DES", Mode: "CBC", Operation: "encrypt"}, profile: nist, status: Broken, rule: "classical/3des"},
	{name: "RC4", use: Use{Algorithm: "RC4", Operation: "encrypt"}, profile: nist, status: Broken, rule: "classical/rc4"},
	{name: "Blowfish", use: Use{Algorithm: "Blowfish", Operation: "encrypt"}, profile: nist, status: Broken, rule: "classical/blowfish"},
	{name: "EC P-256 nist", use: Use{Algorithm: "EC", Parameter: "P-256", Operation: "keygen"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/ec", fix: "Use ML-KEM-768 for key establishment, or ML-DSA-65 for signatures.", deprecated: 2030, disallowed: 2035},
	{name: "EC P-256 nsa", use: Use{Algorithm: "EC", Parameter: "P-256", Operation: "keygen"}, profile: nsa, status: NotApproved, rule: "nsa-2026-12/curves-ec", fix: "Use ML-KEM-1024 for key establishment, or ML-DSA-87 for signatures. Until then, use P-384."},
	{name: "EC P-384 nsa", use: Use{Algorithm: "EC", Parameter: "P-384", Operation: "keygen"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/ec", fix: "Use ML-KEM-1024 for key establishment, or ML-DSA-87 for signatures."},
	{name: "EC P-192", use: Use{Algorithm: "EC", Parameter: "P-192", Operation: "keygen"}, profile: nist, status: Broken, rule: "classical/ec-short", noDates: true},
	{name: "EC with no curve", use: Use{Algorithm: "EC", Operation: "keygen"}, profile: nsa, status: QuantumVulnerable, rule: "ir8547/ec"},
	{name: "algorithm with no row", use: Use{Algorithm: "PBKDF2", Operation: "kdf"}, profile: nist, status: Unknown},
	{name: "empty use", use: Use{}, profile: nsa, status: Unknown},
	{name: "JCA MD5withRSA with no operation", use: Use{Algorithm: "RSA", Hash: "MD5"}, profile: nist, status: Broken, rule: "classical/md5-signature"},
	{name: "JCA SHA1withRSA with no operation", use: Use{Algorithm: "RSA", Hash: "SHA-1"}, profile: nist, status: NotApproved, rule: "classical/sha1-verify"},
	{name: "JCA SHA1withECDSA with no operation", use: Use{Algorithm: "ECDSA", Hash: "SHA-1"}, profile: nist, status: NotApproved, rule: "classical/sha1-verify"},
	{name: "JCA SHA1withECDSA with no operation under nsa", use: Use{Algorithm: "ECDSA", Parameter: "P-384", Hash: "SHA-1"}, profile: nsa, status: NotApproved, rule: "classical/sha1-verify"},
	{name: "RSA OAEP with SHA-1 is no signature", use: Use{Algorithm: "RSA", Hash: "SHA-1", Padding: "OAEP"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/rsa"},
	{name: "RSA with SHA-256 and no operation", use: Use{Algorithm: "RSA", Hash: "SHA-256"}, profile: nist, status: QuantumVulnerable, rule: "ir8547/rsa"},
	{name: "MD4", use: Use{Algorithm: "MD4", Operation: "hash"}, profile: nist, status: Broken, rule: "classical/md4"},
	{name: "MD2", use: Use{Algorithm: "MD2", Operation: "hash"}, profile: nsa, status: Broken, rule: "classical/md2"},
	{name: "JCA MD2withRSA with no operation", use: Use{Algorithm: "RSA", Hash: "MD2"}, profile: nist, status: Broken, rule: "classical/md2-signature"},
	{name: "JCA MD4withRSA with no operation", use: Use{Algorithm: "RSA", Hash: "MD4"}, profile: nist, status: Broken, rule: "classical/md4-signature"},
	{name: "ECDSA sign with MD4", use: Use{Algorithm: "ECDSA", Parameter: "P-384", Hash: "MD4", Operation: "sign"}, profile: nsa, status: Broken, rule: "classical/md4-signature"},
	{name: "RIPEMD-160 has no row", use: Use{Algorithm: "RIPEMD-160", Operation: "hash"}, profile: nist, status: Unknown},
	{name: "RC2 has no row", use: Use{Algorithm: "RC2", Operation: "encrypt"}, profile: nist, status: Unknown},
}

func TestJudge(t *testing.T) {
	for _, c := range judgeCases {
		t.Run(c.name, func(t *testing.T) {
			p, err := ProfileNamed(c.profile)
			require.NoError(t, err)
			v := p.Judge(c.use)
			assert.Equal(t, c.status, v.Status)
			assert.Equal(t, c.rule, v.Rule)
			if c.fix != "" {
				assert.Equal(t, c.fix, v.Fix)
			}
			if c.deprecated != 0 || c.disallowed != 0 {
				assert.Equal(t, c.deprecated, v.DeprecatedAfter)
				assert.Equal(t, c.disallowed, v.DisallowedAfter)
			}
			if c.noDates {
				assert.Zero(t, v.DeprecatedAfter)
				assert.Zero(t, v.DisallowedAfter)
			}
			if v.Status == Unknown {
				assert.Empty(t, v.Rules)
				assert.Empty(t, v.Sources)
				return
			}
			assert.Contains(t, v.Rules, v.Rule)
			assert.NotEmpty(t, v.Why)
			assert.Len(t, v.Sources, len(unique(sourcesOf(t, v.Rules))))
			if v.Status != Acceptable {
				assert.NotEmpty(t, v.Fix, "a status that needs action has a fix")
			}
		})
	}
}

func TestJudgeMergesAllMatchingRows(t *testing.T) {
	p, err := ProfileNamed(nsa)
	require.NoError(t, err)
	v := p.Judge(Use{Algorithm: "ECDSA", Parameter: "P-256", Hash: "SHA-1", Operation: "sign"})
	assert.Equal(t, Broken, v.Status)
	assert.Equal(t, "classical/sha1-signature", v.Rule)
	assert.Equal(t, []string{"classical/sha1-signature", "ir8547/ecdsa", "nsa-2026-12/curves-signature"}, v.Rules)
	assert.Zero(t, v.DeprecatedAfter, "a broken use has no deprecation date")
	assert.Zero(t, v.DisallowedAfter)
	assert.Len(t, v.Sources, 3)
}

func TestEarliest(t *testing.T) {
	cases := []struct{ a, b, want int }{
		{0, 0, 0}, {0, 2030, 2030}, {2030, 0, 2030}, {2030, 2035, 2030}, {2035, 2030, 2030},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, earliest(c.a, c.b), "%d %d", c.a, c.b)
	}
}

// allUses gives a use for each known algorithm with each curve, three key
// sizes, no parameter, each operation and the root mark.
func allUses() []Use {
	params := append([]string{"", "1024", "2048", "3072"}, names.Curves()...)
	var out []Use
	for _, a := range names.Known() {
		for _, p := range params {
			for _, op := range names.Operations() {
				for _, root := range []bool{false, true} {
					out = append(out, Use{Algorithm: a, Parameter: p, Operation: op, Root: root})
				}
			}
		}
	}
	return out
}

// weakerSets are the parameter sets and curves that the NSA advisory does
// not approve: page 6 asks for ML-KEM-1024 and ML-DSA-87, and page 1 lists
// curves other than P-384 and P-521 as not approved.
var weakerSets = []string{"ML-KEM-512", "ML-KEM-768", "ML-DSA-44", "ML-DSA-65", "P-192", "P-224", "P-256", "X25519", "Curve25519", "Ed25519"}

func TestNoNSAFixNamesAWeakerParameterSet(t *testing.T) {
	p, err := ProfileNamed(nsa)
	require.NoError(t, err)
	for _, u := range allUses() {
		v := p.Judge(u)
		for _, set := range weakerSets {
			assert.NotContains(t, v.Fix, set, "%+v: rule %s", u, v.Rule)
		}
	}
}

func TestOwnRowWinsATieWithTheBase(t *testing.T) {
	p, err := ProfileNamed(nsa)
	require.NoError(t, err)
	v := p.Judge(Use{Algorithm: "DSA", Operation: "sign"})
	assert.Equal(t, "nsa-2026-12/dsa", v.Rule)
	assert.Equal(t, []string{"classical/dsa", "nsa-2026-12/dsa"}, v.Rules)
}

func sourcesOf(t *testing.T, ids []string) []string {
	t.Helper()
	byID := map[string]rule{}
	for _, r := range mustTable().rows {
		byID[r.ID] = r
	}
	var out []string
	for _, id := range ids {
		r, ok := byID[id]
		require.True(t, ok, id)
		out = append(out, r.Source)
	}
	return out
}

func unique(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// TestNSARowsQuoteTheAdvisory keeps each nsa-2026-12 row tied to the text
// of the advisory. The advisory gives no date, and it says "not approved",
// never "broken".
func TestNSARowsQuoteTheAdvisory(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "nsa-pp-26-4956.txt"))
	require.NoError(t, err)
	header, body, ok := strings.Cut(string(raw), "\n")
	require.True(t, ok)
	require.Contains(t, header, "PP-26-4956")
	pages := strings.Split(body, "\f")
	n := 0
	for _, r := range mustTable().rows {
		if !strings.HasPrefix(r.ID, nsa+"/") {
			continue
		}
		n++
		require.NotEmpty(t, r.Quote, r.ID)
		require.Positive(t, r.Page, r.ID)
		require.LessOrEqual(t, r.Page, len(pages), r.ID)
		assert.Contains(t, collapse(pages[r.Page-1]), collapse(r.Quote), "%s: the quote is not on page %d of the advisory", r.ID, r.Page)
		assert.Zero(t, r.DeprecatedAfter, r.ID)
		assert.Zero(t, r.DisallowedAfter, r.ID)
		assert.NotEqual(t, Broken, r.Status, r.ID)
		assert.Contains(t, r.Why, "not approved in CNSA 2.0 or CNSA 1.0", r.ID)
	}
	assert.Positive(t, n)
	p, err := ProfileNamed(nsa)
	require.NoError(t, err)
	require.NotEmpty(t, p.fixes)
	for id, f := range p.fixes {
		require.NotEmpty(t, f.Quote, id)
		require.Positive(t, f.Page, id)
		for _, q := range f.Quote {
			assert.Contains(t, collapse(pages[f.Page-1]), collapse(q), "the fix of %s under %s: the quote is not on page %d", id, nsa, f.Page)
		}
	}
}

func collapse(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestEachRowHasASource(t *testing.T) {
	for _, r := range mustTable().rows {
		assert.True(t, strings.HasPrefix(r.Source, "https://"), "%s has no https source", r.ID)
		assert.NotEmpty(t, r.Why, r.ID)
		assert.True(t, r.Status.Valid() && r.Status != Unknown, "%s has the status %q", r.ID, r.Status)
		if r.Status != Acceptable {
			assert.NotEmpty(t, r.Fix["default"], "%s needs action and has no default fix", r.ID)
		}
		for op := range r.Fix {
			assert.True(t, op == "default" || names.IsOperation(op), "%s has a fix for %q", r.ID, op)
		}
	}
}

func TestRowNamesAreCanonical(t *testing.T) {
	for _, r := range mustTable().rows {
		for _, a := range r.Match.Algorithm {
			got, ok := names.Algorithm(a)
			assert.True(t, ok && got == a, "%s: %q is not a canonical algorithm", r.ID, a)
		}
		for _, h := range r.Match.Hash {
			got, ok := names.Hash(h)
			assert.True(t, ok && got == h, "%s: %q is not a canonical hash", r.ID, h)
		}
		for _, m := range r.Match.Mode {
			got, ok := names.Mode(m)
			assert.True(t, ok && got == m, "%s: %q is not a canonical mode", r.ID, m)
		}
		for _, p := range r.Match.Padding {
			got, ok := names.Padding(p)
			assert.True(t, ok && got == p, "%s: %q is not a canonical padding", r.ID, p)
		}
		for _, op := range r.Match.Operation {
			assert.True(t, names.IsOperation(op), "%s: %q is not an operation", r.ID, op)
		}
		if pm := r.Match.Parameter; pm != nil {
			for _, p := range append(append([]string(nil), pm.In...), pm.NotIn...) {
				assert.True(t, names.IsCurve(p) || names.OwnCurve(p) != "", "%s: %q is not a canonical curve", r.ID, p)
			}
		}
	}
}

func TestRowIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range mustTable().rows {
		assert.False(t, seen[r.ID], "%s is listed two times", r.ID)
		seen[r.ID] = true
	}
}

func TestProfileKeepsItsBase(t *testing.T) {
	tab := mustTable()
	for _, name := range Profiles() {
		p, err := ProfileNamed(name)
		require.NoError(t, err)
		if p.base == "" {
			continue
		}
		base, err := ProfileNamed(p.base)
		require.NoError(t, err)
		for _, r := range base.rows {
			assert.Contains(t, p.rows, r, "profile %s drops the row %s of its base %s", name, tab.rows[r].ID, p.base)
		}
	}
}

var severity = map[Status]int{Unknown: 0, Acceptable: 1, QuantumVulnerable: 2, NotApproved: 3, Broken: 4}

func TestStricterProfileNeverLowersAStatus(t *testing.T) {
	loose, err := ProfileNamed(nist)
	require.NoError(t, err)
	strict, err := ProfileNamed(nsa)
	require.NoError(t, err)
	uses := allUses()
	for _, c := range judgeCases {
		uses = append(uses, c.use)
	}
	for _, u := range uses {
		a, b := loose.Judge(u), strict.Judge(u)
		assert.GreaterOrEqual(t, severity[b.Status], severity[a.Status], "%+v: %s under %s, %s under %s", u, a.Status, nist, b.Status, nsa)
	}
}

func TestStatusOrderCoversEachStatus(t *testing.T) {
	assert.Len(t, severity, len(Statuses()))
	for _, s := range Statuses() {
		assert.Contains(t, severity, s)
		assert.True(t, s.Valid(), s)
	}
	assert.False(t, Status("weak").Valid())
}

func TestProfiles(t *testing.T) {
	assert.Equal(t, []string{nist, nsa}, Profiles())
	assert.Equal(t, []string{"cnsa-2.0"}, Reserved())
	for _, name := range Profiles() {
		p, err := ProfileNamed(name)
		require.NoError(t, err)
		assert.Equal(t, name, p.Name())
		assert.NotEmpty(t, p.Title())
	}
}

func TestReservedProfileIsNotAvailable(t *testing.T) {
	_, err := ProfileNamed("cnsa-2.0")
	require.ErrorIs(t, err, ErrReservedProfile)
	assert.EqualError(t, err, "the crypto profile cnsa-2.0 is not available in this version of vet. Use nist-ir-8547 or nsa-2026-12")
	_, err = ProfileNamed("nist")
	require.ErrorIs(t, err, ErrUnknownProfile)
	assert.EqualError(t, err, `unknown crypto profile "nist": use nist-ir-8547 or nsa-2026-12`)
}

// TestRulesVersionMatchesTheData fails when the rule data changes and
// Version does not. A report names the rules version that judged it, so a
// data change with no new version makes two reports with one version
// disagree.
func TestRulesVersionMatchesTheData(t *testing.T) {
	got := dataHash()
	assert.Equal(t, Hashes[Version], got,
		"the crypto rule data changed: raise Version to %d and add this row to Hashes:\n\t%d: %q,", Version+1, Version+1, got)
}

// TestRulesHashesOnlyGrow checks that the versions run from 1 to Version
// with no gap, and that no two versions have one hash.
func TestRulesHashesOnlyGrow(t *testing.T) {
	seen := map[string]int{}
	for v := 1; v <= Version; v++ {
		h, ok := Hashes[v]
		require.True(t, ok, "Hashes has no row for version %d", v)
		assert.NotContains(t, seen, h, "versions %d and %d have one hash", v, seen[h])
		seen[h] = v
	}
	assert.Len(t, Hashes, Version)
}

// TestRulesDocIsCurrent keeps the generated block of docs/crypto-rules.md
// equal to the rule table. make golden rewrites it.
func TestRulesDocIsCurrent(t *testing.T) {
	path := filepath.Join("..", "..", "..", "docs", "crypto-rules.md")
	doc, err := os.ReadFile(path)
	require.NoError(t, err)
	start, end := strings.Index(string(doc), DocStart), strings.Index(string(doc), DocEnd)
	require.True(t, start >= 0 && end > start, "docs/crypto-rules.md has no %s block", DocStart)
	got := string(doc[:start+len(DocStart)]) + "\n\n" + Table() + "\n" + string(doc[end:])
	golden.Assert(t, path, []byte(got))
}

func TestWhyOfARuleOfTheProfile(t *testing.T) {
	nist, err := ProfileNamed("nist-ir-8547")
	require.NoError(t, err)
	nsa, err := ProfileNamed("nsa-2026-12")
	require.NoError(t, err)
	v := nsa.Judge(Use{Algorithm: "ECDSA", Parameter: "P-256", Operation: "sign"})
	require.Equal(t, NotApproved, v.Status)
	assert.Equal(t, v.Why, nsa.Why(v.Rule))
	assert.Equal(t, nist.Judge(Use{Algorithm: "MD5"}).Why, nsa.Why("classical/md5"), "a profile has the rows of its base")
	assert.Empty(t, nist.Why(v.Rule), "nist-ir-8547 does not have the rows of nsa-2026-12")
	assert.Empty(t, nist.Why("no/such-rule"))
}

func TestOnlyAQuantumVulnerableOrAcceptableUseHasDates(t *testing.T) {
	cases := []struct {
		profile  string
		use      Use
		status   Status
		dep, dis int
	}{
		{"nsa-2026-12", Use{Algorithm: "ECDSA", Parameter: "P-256", Operation: "sign"}, NotApproved, 0, 0},
		{"nsa-2026-12", Use{Algorithm: "Ed25519", Operation: "sign"}, NotApproved, 0, 0},
		{"nist-ir-8547", Use{Algorithm: "RSA", Parameter: "2048", Hash: "SHA-1", Operation: "verify"}, NotApproved, 0, 0},
		{"nsa-2026-12", Use{Algorithm: "RSA", Parameter: "2048", Hash: "SHA-1", Operation: "verify"}, NotApproved, 0, 0},
		{"nist-ir-8547", Use{Algorithm: "MD5", Operation: "hash"}, Broken, 0, 0},
		{"nist-ir-8547", Use{Algorithm: "RSA", Parameter: "2048", Operation: "sign"}, QuantumVulnerable, 2030, 2035},
		{"nsa-2026-12", Use{Algorithm: "ECDSA", Parameter: "P-384", Operation: "sign"}, QuantumVulnerable, 2030, 2035},
		{"nist-ir-8547", Use{Algorithm: "SHA-224", Operation: "hash"}, Acceptable, 0, 2030},
	}
	for _, tc := range cases {
		p, err := ProfileNamed(tc.profile)
		require.NoError(t, err)
		v := p.Judge(tc.use)
		assert.Equal(t, tc.status, v.Status, "%s %+v", tc.profile, tc.use)
		assert.Equal(t, tc.dep, v.DeprecatedAfter, "%s %+v", tc.profile, tc.use)
		assert.Equal(t, tc.dis, v.DisallowedAfter, "%s %+v", tc.profile, tc.use)
	}
}
