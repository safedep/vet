// Package crypto is the control of the crypto uses of the code. The codeusage
// enricher judges each crypto asset under the crypto profile of the scan.
// The control turns each judged occurrence into a finding.
package crypto

import (
	"context"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/crypto/rules"
	"github.com/safedep/vet/v2/internal/plugins/internal/optschema"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
	"github.com/safedep/vet/v2/report"
)

// Name is the plugin name and the config key under plugins.
const Name = "crypto"

const (
	// IDBroken is the control id of a broken or a not approved crypto use.
	IDBroken = "crypto-broken"
	// IDQuantumVulnerable is the control id of a quantum-vulnerable crypto
	// use.
	IDQuantumVulnerable = "crypto-quantum-vulnerable"
)

var infos = []plugin.ControlInfo{
	{
		ID: IDBroken, Family: finding.FamilyCrypto, Severity: finding.SeverityLow,
		Title:       "Broken or not approved crypto",
		Description: "The code uses an algorithm, a key size, a mode or a hash that the crypto profile of the scan marks as broken or not approved. The finding names the rule and its source.",
	},
	{
		ID: IDQuantumVulnerable, Family: finding.FamilyCrypto, Severity: finding.SeverityLow,
		Title:       "Quantum-vulnerable crypto",
		Description: "The code uses a public key algorithm that a quantum computer can break, as RSA or ECDSA. The finding gives the year after which the crypto profile does not allow it.",
	},
}

// Options are plugins.crypto.options.
type Options struct {
	// Profile is the crypto profile that judges the crypto uses. With no
	// profile, the control is idle and the scan judges nothing.
	Profile string `json:"profile" jsonschema:"enum=nist-ir-8547,enum=nsa-2026-12,enum=cnsa-2.0"`
}

// Control gives a finding for each crypto use that the profile does not
// accept.
type Control struct {
	profile *rules.Profile
}

// New builds the control. An unknown or a reserved profile is an error.
func New(cfg plugin.Config) (plugin.Control, error) {
	p, err := ProfileOf(cfg)
	if err != nil {
		return nil, err
	}
	return &Control{profile: p}, nil
}

// ProfileOf reads the crypto profile of the options, or nil when they set
// none. It is the one reader of the option.
func ProfileOf(cfg plugin.Config) (*rules.Profile, error) {
	var o Options
	if cfg != nil {
		if err := cfg.Decode(&o); err != nil {
			return nil, err
		}
	}
	if o.Profile == "" {
		return nil, nil
	}
	return rules.ProfileNamed(o.Profile)
}

// Info names the profile and the rules version for the report header, or
// is nil with no profile.
func Info(p *rules.Profile) *report.CryptoInfo {
	if p == nil {
		return nil
	}
	return &report.CryptoInfo{Profile: p.Name(), RulesVersion: rules.Version}
}

// Idle reports a control with no profile. The scan then leaves it out.
func (c *Control) Idle() bool { return c.profile == nil }

// Controls describes the two control ids.
func (*Control) Controls() []plugin.ControlInfo { return infos }

// OptionsSchema returns the JSON Schema of the options.
func (*Control) OptionsSchema() []byte { return optschema.Of(&Options{}) }

// Evaluate gives no finding for a manifest.
func (*Control) Evaluate(context.Context, *model.Manifest, plugin.State) ([]finding.Finding, error) {
	return nil, nil
}

// EvaluateApplication gives a finding for each occurrence of a broken, a
// not approved or a quantum-vulnerable crypto asset. In pull request mode
// it gives one only for an occurrence that the change adds.
func (c *Control) EvaluateApplication(ctx context.Context, s plugin.State) ([]finding.Finding, error) {
	if c.profile == nil {
		return nil, nil
	}
	var out []finding.Finding
	for capability, err := range s.Capabilities(ctx) {
		if err != nil {
			return nil, err
		}
		if capability.Change == model.ChangeRemoved {
			continue
		}
		for i := range capability.CryptoAssets {
			out = append(out, c.findings(capability.ID, &capability.CryptoAssets[i])...)
		}
	}
	return out, nil
}
