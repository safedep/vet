package rules

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/safedep/vet/v2/internal/crypto/names"
)

//go:embed classical.yaml ir8547.yaml nsa-2026-12.yaml profiles.yaml
var data embed.FS

// ruleFiles are the files of rows, in the order of the table. The prefix
// of each row id is the name of its file.
var ruleFiles = []string{"classical.yaml", "ir8547.yaml", "nsa-2026-12.yaml"}

const profilesFile = "profiles.yaml"

type rule struct {
	ID              string            `yaml:"id"`
	Match           match             `yaml:"match"`
	Status          Status            `yaml:"status"`
	Why             string            `yaml:"why"`
	Fix             map[string]string `yaml:"fix"`
	Source          string            `yaml:"source"`
	Quote           string            `yaml:"quote"`
	Page            int               `yaml:"page"`
	DeprecatedAfter int               `yaml:"deprecated_after"`
	DisallowedAfter int               `yaml:"disallowed_after"`
}

type match struct {
	Algorithm []string        `yaml:"algorithm"`
	Hash      []string        `yaml:"hash"`
	Mode      []string        `yaml:"mode"`
	Padding   []string        `yaml:"padding"`
	Operation []string        `yaml:"operation"`
	Parameter *parameterMatch `yaml:"parameter"`
	Root      bool            `yaml:"root"`
}

// parameterMatch holds exactly one condition.
type parameterMatch struct {
	Below   int      `yaml:"below"`
	AtLeast int      `yaml:"at_least"`
	In      []string `yaml:"in"`
	NotIn   []string `yaml:"not_in"`
}

type table struct {
	rows     []rule
	profiles []*Profile
	reserved []string
}

// mustTable loads the embedded table one time. The data is part of the
// binary and the tests load it, so an error is a bug of the build.
var mustTable = sync.OnceValue(func() *table {
	tab, err := load()
	if err != nil {
		panic(fmt.Sprintf("crypto rules: %v", err))
	}
	return tab
})

func load() (*table, error) {
	tab := &table{}
	seen := map[string]bool{}
	for _, f := range ruleFiles {
		var doc struct {
			Rules []rule `yaml:"rules"`
		}
		if err := decode(f, &doc); err != nil {
			return nil, err
		}
		prefix := strings.TrimSuffix(f, ".yaml") + "/"
		for _, r := range doc.Rules {
			if !strings.HasPrefix(r.ID, prefix) {
				return nil, fmt.Errorf("%s: the id %q does not start with %q", f, r.ID, prefix)
			}
			if seen[r.ID] {
				return nil, fmt.Errorf("%s: the id %q is listed two times", f, r.ID)
			}
			seen[r.ID] = true
			if err := r.validate(); err != nil {
				return nil, fmt.Errorf("%s: %s: %w", f, r.ID, err)
			}
			tab.rows = append(tab.rows, r)
		}
	}
	return tab, tab.loadProfiles()
}

func decode(file string, v any) error {
	b, err := data.ReadFile(file)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

func (r rule) validate() error {
	return errors.Join(r.validateText(), r.Match.validate())
}

func (r rule) validateText() error {
	if !r.Status.Valid() || r.Status == Unknown {
		return fmt.Errorf("the status %q is not a status of a row", r.Status)
	}
	if r.Why == "" || !strings.HasPrefix(r.Source, "https://") {
		return fmt.Errorf("a row needs a why and an https source")
	}
	if r.Status != Acceptable && r.Fix["default"] == "" {
		return fmt.Errorf("a row with the status %s needs a default fix", r.Status)
	}
	return validateFix(r.Fix)
}

func validateFix(fix map[string]string) error {
	for op := range fix {
		if op != "default" && !names.IsOperation(op) {
			return fmt.Errorf("the fix key %q is not an operation", op)
		}
	}
	return nil
}

func (m match) validate() error {
	if len(m.Algorithm)+len(m.Hash)+len(m.Mode)+len(m.Padding)+len(m.Operation) == 0 && m.Parameter == nil && !m.Root {
		return fmt.Errorf("a row needs a match")
	}
	lists := []struct {
		kind  string
		items []string
		f     func(string) (string, bool)
	}{
		{"algorithm", m.Algorithm, names.Algorithm},
		{"hash", m.Hash, names.Hash},
		{"mode", m.Mode, names.Mode},
		{"padding", m.Padding, names.Padding},
	}
	for _, l := range lists {
		for _, s := range l.items {
			if got, ok := l.f(s); !ok || got != s {
				return fmt.Errorf("the %s %q is not a canonical name", l.kind, s)
			}
		}
	}
	for _, op := range m.Operation {
		if !names.IsOperation(op) {
			return fmt.Errorf("the operation %q is not an operation", op)
		}
	}
	if p := m.Parameter; p != nil {
		n := 0
		for _, set := range []bool{p.Below > 0, p.AtLeast > 0, len(p.In) > 0, len(p.NotIn) > 0} {
			if set {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("a parameter match needs exactly one of below, at_least, in and not_in")
		}
		for _, c := range append(append([]string(nil), p.In...), p.NotIn...) {
			if !names.IsCurve(c) && names.OwnCurve(c) == "" {
				return fmt.Errorf("the parameter %q of in or not_in is not a canonical curve", c)
			}
		}
	}
	return nil
}

func (tab *table) loadProfiles() error {
	var doc struct {
		Profiles []struct {
			Name  string                `yaml:"name"`
			Title string                `yaml:"title"`
			Base  string                `yaml:"base"`
			Rules []string              `yaml:"rules"`
			Fixes map[string]profileFix `yaml:"fixes"`
		} `yaml:"profiles"`
		Reserved []string `yaml:"reserved"`
	}
	if err := decode(profilesFile, &doc); err != nil {
		return err
	}
	tab.reserved = doc.Reserved
	byName := map[string]*Profile{}
	for _, d := range doc.Profiles {
		p := &Profile{name: d.Name, title: d.Title, base: d.Base, tab: tab}
		if d.Base != "" {
			base, ok := byName[d.Base]
			if !ok {
				return fmt.Errorf("%s: the base %q of %s is not a profile above it", profilesFile, d.Base, d.Name)
			}
			p.rows = append(p.rows, base.rows...)
			p.nbase = len(p.rows)
		}
		for id, f := range d.Fixes {
			if !p.hasBaseRow(id) {
				return fmt.Errorf("%s: %s has a fix for %q, which is not a row of its base", profilesFile, d.Name, id)
			}
			if f.Fix["default"] == "" {
				return fmt.Errorf("%s: the fix of %s under %s needs a default", profilesFile, id, d.Name)
			}
			if err := validateFix(f.Fix); err != nil {
				return fmt.Errorf("%s: %s: %w", profilesFile, id, err)
			}
		}
		p.fixes = d.Fixes
		for _, pattern := range d.Rules {
			found := false
			for i, r := range tab.rows {
				if matchesPattern(pattern, r.ID) {
					p.rows = append(p.rows, i)
					found = true
				}
			}
			if !found {
				return fmt.Errorf("%s: the pattern %q of %s names no row", profilesFile, pattern, d.Name)
			}
		}
		byName[d.Name] = p
		tab.profiles = append(tab.profiles, p)
	}
	return nil
}

func (p *Profile) hasBaseRow(id string) bool {
	for _, i := range p.rows[:p.nbase] {
		if p.tab.rows[i].ID == id {
			return true
		}
	}
	return false
}

func matchesPattern(pattern, id string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(id, prefix)
	}
	return pattern == id
}

// dataHash is the SHA-256 of the rule files and the profile file.
func dataHash() string {
	h := sha256.New()
	for _, f := range append(append([]string(nil), ruleFiles...), profilesFile) {
		b, err := data.ReadFile(f)
		if err != nil {
			panic(fmt.Sprintf("crypto rules: %v", err))
		}
		h.Write([]byte(f + "\x00" + strconv.Itoa(len(b)) + "\x00"))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}
