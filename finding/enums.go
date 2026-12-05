package finding

import (
	"fmt"
	"strings"
)

// Severity is a closed set of severities.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Severities returns every severity, from the most severe.
func Severities() []Severity {
	return []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
}

// Rank returns 4 for critical down to 0 for info, and -1 for an unknown value.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	}
	return -1
}

// Valid reports whether the severity is in the closed set.
func (s Severity) Valid() bool { return s.Rank() >= 0 }

// Title returns the severity with a capital first letter, for example
// "High".
func (s Severity) Title() string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(string(s[:1])) + string(s[1:])
}

// AtLeast reports whether s is as severe as other or more severe.
func (s Severity) AtLeast(other Severity) bool { return s.Rank() >= other.Rank() }

// ParseSeverity parses a severity name, with any case.
func ParseSeverity(v string) (Severity, error) {
	s := Severity(strings.ToLower(strings.TrimSpace(v)))
	if !s.Valid() {
		return "", fmt.Errorf("unknown severity %q: use one of critical, high, medium, low, info", v)
	}
	return s, nil
}

// Confidence is a closed set of confidence levels.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Valid reports whether the confidence is in the closed set.
func (c Confidence) Valid() bool {
	switch c {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
		return true
	}
	return false
}

// Rank orders the confidence levels. A higher rank is a stronger level, and
// an unknown level ranks 0.
func (c Confidence) Rank() int {
	switch c {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	}
	return 0
}

// Family groups controls for the report summary.
type Family string

const (
	FamilyMalware       Family = "malware"
	FamilyVulnerability Family = "vulnerability"
	FamilyCooldown      Family = "cooldown"
	FamilyWorkflow      Family = "workflow"
	FamilyLockfile      Family = "lockfile"
	FamilyAgentConfig   Family = "agent-config"
	// FamilyHiddenCode holds the findings of code that a file hides: after
	// a run of spaces, in a file that claims to be a font, in invisible
	// Unicode characters, or in an npm entry script, and of a script that
	// rewrites the git history.
	FamilyHiddenCode Family = "hidden-code"
	FamilyAIBOM      Family = "ai-bom"
	// FamilyModel holds the findings of an attack in a model file: code
	// that runs on load, a poisoned chat template, or bytes that a file
	// hides. A loader CVE stays in the vulnerability family.
	FamilyModel      Family = "model"
	FamilyLicense    Family = "license"
	FamilyHygiene    Family = "hygiene"
	FamilyReputation Family = "reputation"
	// FamilyPolicy holds the findings of the policy rules that run on each
	// package.
	FamilyPolicy Family = "policy"
	// FamilyCrypto holds the findings of a crypto use that a crypto profile
	// judges broken, not approved or quantum-vulnerable.
	FamilyCrypto Family = "crypto"
)

// Families returns every family.
func Families() []Family {
	return []Family{
		FamilyMalware, FamilyVulnerability, FamilyCooldown, FamilyWorkflow, FamilyLockfile,
		FamilyAgentConfig, FamilyHiddenCode, FamilyAIBOM, FamilyModel, FamilyLicense, FamilyHygiene, FamilyReputation, FamilyPolicy,
		FamilyCrypto,
	}
}

// Valid reports whether the family is in the closed set.
func (f Family) Valid() bool {
	for _, v := range Families() {
		if v == f {
			return true
		}
	}
	return false
}

// SubjectKind names the kind of a finding subject.
type SubjectKind string

const (
	SubjectPackage     SubjectKind = "package"
	SubjectFile        SubjectKind = "file"
	SubjectManifest    SubjectKind = "manifest"
	SubjectApplication SubjectKind = "application"
)
