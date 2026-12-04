package rules

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateRejectsABadRow(t *testing.T) {
	good := rule{
		ID: "classical/x", Status: Broken, Why: "why", Source: "https://example.org",
		Fix: map[string]string{"default": "fix"}, Match: match{Algorithm: []string{"MD5"}},
	}
	assert.NoError(t, good.validate())
	cases := map[string]func(r *rule){
		"empty match":         func(r *rule) { r.Match = match{} },
		"curve not canonical": func(r *rule) { r.Match.Parameter = &parameterMatch{NotIn: []string{"p384"}} },
		"key size as a curve": func(r *rule) { r.Match.Parameter = &parameterMatch{In: []string{"384"}} },
		"two conditions":      func(r *rule) { r.Match.Parameter = &parameterMatch{Below: 1, AtLeast: 2} },
		"unknown algorithm":   func(r *rule) { r.Match.Algorithm = []string{"md5"} },
		"unknown operation":   func(r *rule) { r.Match.Operation = []string{"digest"} },
		"no default fix":      func(r *rule) { r.Fix = map[string]string{"hash": "x"} },
		"bad fix key":         func(r *rule) { r.Fix["digest"] = "x" },
		"unknown status":      func(r *rule) { r.Status = "weak" },
		"unknown as a status": func(r *rule) { r.Status = Unknown },
		"no https source":     func(r *rule) { r.Source = "http://example.org" },
		"no why":              func(r *rule) { r.Why = "" },
	}
	for name, mutate := range cases {
		r := good
		r.Fix = map[string]string{"default": "fix"}
		r.Match = match{Algorithm: []string{"MD5"}}
		mutate(&r)
		assert.Error(t, r.validate(), name)
	}
}
