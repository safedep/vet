// Package rules judges a crypto use under a crypto profile. A crypto rule
// is one row of the embedded YAML table, with its source. A crypto profile
// is a named set of rows. A new advisory is new rows and a new Version.
package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/safedep/vet/v2/internal/crypto/names"
)

// Status is the judgement of a crypto use under a crypto profile. The
// values are the values of finding.CryptoStatus.
type Status string

const (
	Broken            Status = "broken"
	NotApproved       Status = "not-approved"
	QuantumVulnerable Status = "quantum-vulnerable"
	Acceptable        Status = "acceptable"
	Unknown           Status = "unknown"
)

// statuses lists the statuses from the most severe to the least.
var statuses = []Status{Broken, NotApproved, QuantumVulnerable, Acceptable, Unknown}

// Statuses returns every status, the most severe first.
func Statuses() []Status { return append([]Status(nil), statuses...) }

// Valid reports whether s is a status.
func (s Status) Valid() bool { return slices.Contains(statuses, s) }

// Use is one crypto use to judge.
type Use struct {
	Algorithm string
	// Parameter is the key size, the curve or the parameter set, or ""
	// when it is not known.
	Parameter string
	// KeyBits is the key size in bits. With 0, Judge reads it from
	// Parameter.
	KeyBits   int
	Hash      string
	Mode      string
	Padding   string
	Operation string
	// Root marks a key that the code makes for a root or CA certificate.
	Root bool
}

// Verdict is the judgement of a use.
type Verdict struct {
	Status Status
	// Rule is the first row with the status, in the order of the profile.
	Rule string
	// Rules lists all the rows that match, in the order of the profile.
	Rules []string
	// Why and Fix are the text of Rule. Fix is the fix for the operation,
	// else the default fix.
	Why string
	Fix string
	// DeprecatedAfter and DisallowedAfter are the earliest years of the
	// rows that match, or 0.
	DeprecatedAfter int
	DisallowedAfter int
	// Sources lists the source of each row that matches, each one time.
	Sources []string
}

// Profile is a crypto profile: a named list of rows.
type Profile struct {
	name  string
	title string
	base  string
	// rows are indexes into the table, in the order of the profile: the
	// rows of the base first, then the own rows from position nbase.
	rows  []int
	nbase int
	// fixes replace the fix of a base row under this profile, by row id.
	fixes map[string]profileFix
	tab   *table
}

// profileFix is the fix of a base row under a profile, with the quote of
// the source that names the target algorithm.
type profileFix struct {
	Fix   map[string]string `yaml:"fix"`
	Quote []string          `yaml:"quote"`
	Page  int               `yaml:"page"`
}

// Name returns the name of the profile, as nist-ir-8547.
func (p *Profile) Name() string { return p.name }

// Title returns the name of the profile for a person.
func (p *Profile) Title() string { return p.title }

var (
	// ErrReservedProfile is the error for a profile name that a later
	// version of vet can ship.
	ErrReservedProfile = errors.New("the crypto profile is not available in this version of vet")
	// ErrUnknownProfile is the error for any other name that is not a
	// profile.
	ErrUnknownProfile = errors.New("unknown crypto profile")
)

// Profiles returns the names of the crypto profiles.
func Profiles() []string {
	tab := mustTable()
	out := make([]string, 0, len(tab.profiles))
	for _, p := range tab.profiles {
		out = append(out, p.name)
	}
	return out
}

// Reserved returns the names that are not yet profiles.
func Reserved() []string { return append([]string(nil), mustTable().reserved...) }

// ProfileNamed returns the profile with a name.
func ProfileNamed(name string) (*Profile, error) {
	tab := mustTable()
	for _, p := range tab.profiles {
		if p.name == name {
			return p, nil
		}
	}
	list := strings.Join(Profiles(), " or ")
	if slices.Contains(tab.reserved, name) {
		return nil, &profileError{err: ErrReservedProfile, msg: fmt.Sprintf("the crypto profile %s is not available in this version of vet. Use %s", name, list)}
	}
	return nil, &profileError{err: ErrUnknownProfile, msg: fmt.Sprintf("unknown crypto profile %q: use %s", name, list)}
}

type profileError struct {
	err error
	msg string
}

func (e *profileError) Error() string { return e.msg }
func (e *profileError) Unwrap() error { return e.err }

// Judge judges a use. Every row of the profile that matches applies, and
// the most severe status wins. On a tie, a row of the profile wins over a
// row of its base, so the profile shows its own rule and fix. With no row,
// the status is Unknown.
//
// A signature with a hash and no operation, as JCA SHA1withRSA, can sign or
// verify. When the two give different statuses, the less severe one
// holds.
func (p *Profile) Judge(u Use) Verdict {
	v := p.judge(u)
	if !signsOrVerifies(u) {
		return v
	}
	sign, verify := u, u
	sign.Operation, verify.Operation = "sign", "verify"
	s, r := p.judge(sign), p.judge(verify)
	if rank(s.Status) > rank(r.Status) {
		r = s
	}
	if r.Status == v.Status {
		return v
	}
	return r
}

// signsOrVerifies reports a use of a signature algorithm with a hash and
// no operation. An OAEP padding is an encryption.
func signsOrVerifies(u Use) bool {
	if u.Operation != "" || u.Hash == "" || u.Padding == "OAEP" {
		return false
	}
	return u.Algorithm == "RSA" || u.Algorithm == "EC" || names.Primitive(u.Algorithm) == "signature"
}

func (p *Profile) judge(u Use) Verdict {
	if u.KeyBits == 0 {
		u.KeyBits = names.KeyBits(u.Parameter)
	}
	v := Verdict{Status: Unknown}
	var win *rule
	winOwn := false
	for pos, i := range p.rows {
		r := &p.tab.rows[i]
		if !r.Match.holds(u) {
			continue
		}
		v.Rules = append(v.Rules, r.ID)
		if !slices.Contains(v.Sources, r.Source) {
			v.Sources = append(v.Sources, r.Source)
		}
		v.DeprecatedAfter = earliest(v.DeprecatedAfter, r.DeprecatedAfter)
		v.DisallowedAfter = earliest(v.DisallowedAfter, r.DisallowedAfter)
		own := pos >= p.nbase
		if win == nil || rank(r.Status) < rank(win.Status) || (rank(r.Status) == rank(win.Status) && own && !winOwn) {
			win, winOwn = r, own
		}
	}
	if win == nil {
		return v
	}
	v.Status, v.Rule, v.Why = win.Status, win.ID, win.Why
	// A date says when a use stops being allowed. A broken or a not
	// approved use is not allowed now, so a date of a less severe row does
	// not apply.
	if v.Status == Broken || v.Status == NotApproved {
		v.DeprecatedAfter, v.DisallowedAfter = 0, 0
	}
	fix := win.Fix
	if f, ok := p.fixes[win.ID]; ok {
		fix = f.Fix
	}
	v.Fix = fix[u.Operation]
	if v.Fix == "" {
		v.Fix = fix["default"]
	}
	return v
}

func rank(s Status) int { return slices.Index(statuses, s) }

func earliest(a, b int) int {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

// holds reports whether each key of the match holds for the use.
func (m match) holds(u Use) bool {
	if !anyOf(m.Algorithm, u.Algorithm) || !anyOf(m.Hash, u.Hash) || !anyOf(m.Mode, u.Mode) ||
		!anyOf(m.Padding, u.Padding) || !anyOf(m.Operation, u.Operation) {
		return false
	}
	if m.Root && !u.Root {
		return false
	}
	return m.Parameter == nil || m.Parameter.holds(u)
}

// anyOf reports whether v is in list. An empty list holds for any value.
func anyOf(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }

// holds reports whether the parameter condition holds. It never holds for
// a parameter that is not known. in and not_in hold only for a curve, so
// a key size is never "not P-384". An algorithm that fixes its curve, as
// X25519, has its name as the parameter.
func (p *parameterMatch) holds(u Use) bool {
	switch {
	case p.Below > 0:
		return u.KeyBits > 0 && u.KeyBits < p.Below
	case p.AtLeast > 0:
		return u.KeyBits >= p.AtLeast
	}
	param := u.Parameter
	if param == "" {
		param = names.OwnCurve(u.Algorithm)
	}
	if param == "" || (!names.IsCurve(param) && param != names.OwnCurve(u.Algorithm)) {
		return false
	}
	if len(p.In) > 0 {
		return slices.Contains(p.In, param)
	}
	return !slices.Contains(p.NotIn, param)
}

// Why returns the reason of a row of the profile, or "" when the profile
// has no row with the id.
func (p *Profile) Why(rule string) string {
	for _, i := range p.rows {
		if r := &p.tab.rows[i]; r.ID == rule {
			return r.Why
		}
	}
	return ""
}
