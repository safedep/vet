// Package controls lists the built-in control plugins and builds the ones
// that the configuration turns on.
package controls

import (
	"fmt"

	"github.com/safedep/vet/v2/internal/plugins/controls/agentconfig"
	"github.com/safedep/vet/v2/internal/plugins/controls/cooldown"
	"github.com/safedep/vet/v2/internal/plugins/controls/crypto"
	"github.com/safedep/vet/v2/internal/plugins/controls/hiddencode"
	"github.com/safedep/vet/v2/internal/plugins/controls/hygiene"
	"github.com/safedep/vet/v2/internal/plugins/controls/license"
	"github.com/safedep/vet/v2/internal/plugins/controls/lockfile"
	"github.com/safedep/vet/v2/internal/plugins/controls/malware"
	"github.com/safedep/vet/v2/internal/plugins/controls/model"
	"github.com/safedep/vet/v2/internal/plugins/controls/reputation"
	"github.com/safedep/vet/v2/internal/plugins/controls/vuln"
	"github.com/safedep/vet/v2/internal/plugins/controls/workflow"
	"github.com/safedep/vet/v2/plugin"
)

// Spec is one built-in control plugin.
type Spec struct {
	Name        string
	Description string
	New         plugin.Factory[plugin.Control]
}

// Builtin returns the built-in control plugins, sorted by name. Each is on
// by default.
func Builtin() []Spec {
	return []Spec{
		{Name: agentconfig.Name, Description: "Checks the config files of AI agents and editors: hooks, tasks, MCP servers and commands that they run.", New: agentconfig.New},
		{Name: crypto.Name, Description: "Judges the crypto uses of the code under a crypto profile. With no profile it does nothing.", New: crypto.New},
		{Name: cooldown.Name, Description: "Reports a package version that is newer than the cooldown window.", New: cooldown.New},
		{Name: hiddencode.Name, Description: "Finds code that a package hides: invisible Unicode, padded lines, and scripts in fonts, images and other data files.", New: hiddencode.New},
		{Name: hygiene.Name, Description: "Reports install scripts, lost provenance, deprecated packages, license changes, non-registry dependencies and a low OpenSSF Scorecard.", New: hygiene.New},
		{Name: license.Name, Description: "Checks the license of each package against the allow and deny lists.", New: license.New},
		{Name: lockfile.Name, Description: "Checks lockfile entries: untrusted registries, wrong URLs, changed integrity hashes, and installed packages that the lockfile does not list.", New: lockfile.New},
		{Name: malware.Name, Description: "Reports a package that SafeDep Threat Intel marks as malicious or suspicious.", New: malware.New},
		{Name: model.Name, Description: "Checks the model files of the target: code that runs on load, poisoned chat templates, and bytes that a file hides.", New: model.New},
		{Name: reputation.Name, Description: "Reports typosquats, new and unpopular packages, version anomalies, starjacking, dependency confusion and new AI capabilities.", New: reputation.New},
		{Name: vuln.Name, Description: "Reports the known vulnerabilities of each package.", New: vuln.New},
		{Name: workflow.Name, Description: "Checks GitHub Actions workflows: dangerous triggers, template injection, unpinned actions, permissions and secrets.", New: workflow.New},
	}
}

// Settings are the plugins section of the configuration.
type Settings interface {
	// PluginEnabled reports whether a plugin is on, with its built-in
	// state when no layer sets it.
	PluginEnabled(name string) bool
	PluginOptions(name string) map[string]any
	// PluginOrigin names the source of one option of a plugin, or "".
	PluginOrigin(name, key string) string
}

// config is the options of one plugin with their sources.
type config struct {
	plugin.MapConfig
	name string
	s    Settings
}

func (c config) Origin(key string) string { return c.s.PluginOrigin(c.name, key) }

// idler is a control that has no work under its options, as the crypto
// control with no profile. Build leaves it out, so the report header does
// not list its control ids.
type idler interface {
	Idle() bool
}

// Control is a built control plugin with its name.
type Control struct {
	Name   string
	Plugin plugin.Control
}

// Build builds each enabled control with its options.
func Build(s Settings) ([]Control, error) {
	var out []Control
	for _, spec := range Builtin() {
		if !s.PluginEnabled(spec.Name) {
			continue
		}
		c, err := spec.New(config{MapConfig: s.PluginOptions(spec.Name), name: spec.Name, s: s})
		if err != nil {
			return nil, fmt.Errorf("plugins.%s.options: %w", spec.Name, err)
		}
		if i, ok := c.(idler); ok && i.Idle() {
			continue
		}
		out = append(out, Control{Name: spec.Name, Plugin: c})
	}
	return out, nil
}
