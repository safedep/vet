// Package sinks lists the report formats. One list serves -o FORMAT and
// --report FORMAT=PATH, and the format name is the sink name.
package sinks

import (
	"fmt"
	"slices"
	"strings"

	"github.com/safedep/dry/usefulerror"

	"github.com/safedep/vet/v2/internal/plugins/bitbucket"
	cloudreport "github.com/safedep/vet/v2/internal/plugins/cloud/report"
	"github.com/safedep/vet/v2/internal/plugins/gitlab"
	"github.com/safedep/vet/v2/internal/plugins/sinks/cyclonedx"
	"github.com/safedep/vet/v2/internal/plugins/sinks/json"
	"github.com/safedep/vet/v2/internal/plugins/sinks/jsonl"
	"github.com/safedep/vet/v2/internal/plugins/sinks/markdown"
	"github.com/safedep/vet/v2/internal/plugins/sinks/plain"
	"github.com/safedep/vet/v2/internal/plugins/sinks/prcomment"
	"github.com/safedep/vet/v2/internal/plugins/sinks/sarif"
	"github.com/safedep/vet/v2/internal/plugins/sinks/table"
	"github.com/safedep/vet/v2/internal/tui/output"
	"github.com/safedep/vet/v2/plugin"
)

// CodeOutput is the error code of a bad -o or --report value. The command
// exits with code 2.
const CodeOutput = "usage_output"

// CodeCloudStdout is the error code of -o cloud. The cloud report is a
// binary stream, and stdout is for text. The command exits with code 2.
const CodeCloudStdout = "usage_cloud_stdout"

// Spec is one report format.
type Spec struct {
	Name        string
	Description string
	New         plugin.Factory[plugin.Sink]
	// Publishes is true when the sink is a plugin.Publisher, so --report
	// takes the format with no path.
	Publishes bool
}

// Registry is a list of formats, sorted by name.
type Registry []Spec

// Builtin returns the built-in formats.
func Builtin() Registry {
	return Registry{
		{Name: bitbucket.Name, Description: "a Bitbucket Code Insights report and its annotations", New: bitbucket.New},
		{Name: cloudreport.Name, Description: "the report for SafeDep Cloud, as a gzip stream of protobuf frames", New: cloudreport.New, Publishes: true},
		{Name: cyclonedx.Name, Description: "a CycloneDX 1.7 BOM of the packages, their vulnerabilities and the code capabilities, with crypto assets", New: cyclonedx.New},
		{Name: gitlab.Name, Description: "a GitLab dependency scanning report of the package findings", New: gitlab.New},
		{Name: json.Name, Description: "the report as one JSON document", New: json.New},
		{Name: jsonl.Name, Description: "one report record on each line, as JSON", New: jsonl.New},
		{Name: markdown.Name, Description: "the gate, what to do and the findings, for a job summary", New: markdown.New},
		{Name: plain.Name, Description: "one finding on each line, with tab separated fields", New: plain.New},
		{Name: prcomment.Name, Description: "one pull request comment that vet edits on each run", New: prcomment.New, Publishes: true},
		{Name: sarif.Name, Description: "SARIF 2.1.0, for code scanning", New: sarif.New},
		{Name: table.Name, Description: "the count cards and the most severe findings", New: table.New},
	}
}

// Formats returns the format names.
func (r Registry) Formats() []string {
	out := make([]string, 0, len(r))
	for _, s := range r {
		out = append(out, s.Name)
	}
	return out
}

// New builds the sink of a format with its options.
func (r Registry) New(format string, cfg plugin.Config) (plugin.Sink, error) {
	i := slices.IndexFunc(r, func(s Spec) bool { return s.Name == format })
	if i < 0 {
		return nil, r.usage(fmt.Sprintf("unknown format %q", format))
	}
	if cfg == nil {
		cfg = plugin.MapConfig(nil)
	}
	s, err := r[i].New(cfg)
	if err != nil {
		return nil, fmt.Errorf("plugins.%s.options: %w", format, err)
	}
	if c, ok := s.(plugin.Checker); ok {
		if err := c.Check(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// moded is a format that draws for the output mode of its destination, as
// the table format does.
type moded interface {
	WithMode(m output.Mode) plugin.Sink
}

var _ moded = table.Sink{}

// WithMode gives a sink the output mode of its destination. A format that
// draws no terminal text stays as it is.
func WithMode(s plugin.Sink, m output.Mode) plugin.Sink {
	if ms, ok := s.(moded); ok {
		return ms.WithMode(m)
	}
	return s
}

// Destination is a format and a path. An empty path is stdout, unless
// Publish is set.
type Destination struct {
	Format string
	Path   string
	// Publish is true for --report FORMAT with no path: the sink publishes
	// the report itself.
	Publish bool
}

// Destinations checks -o and the --report values. It returns the stdout
// destination first. An empty -o picks the default format of the mode.
func (r Registry) Destinations(out string, reports []string, mode output.Mode) ([]Destination, error) {
	if out == "" {
		out = Default(mode)
	}
	if out == cloudreport.Name {
		const msg = "-o cloud: the cloud report is binary, and stdout is for text"
		return nil, usefulerror.NewUsefulError().
			WithCode(CodeCloudStdout).
			WithHumanError(msg).
			WithHelp("Write the cloud report to a file with --report cloud=PATH").
			WithMsg(msg)
	}
	if !slices.Contains(r.Formats(), out) {
		return nil, r.usage(fmt.Sprintf("-o: unknown format %q", out))
	}
	dests := []Destination{{Format: out}}
	seen := map[string]bool{}
	published := map[string]bool{}
	for _, v := range reports {
		format, path, ok := strings.Cut(v, "=")
		if !ok && r.publishes(format) {
			if published[format] {
				return nil, r.usage(fmt.Sprintf("--report %q: another --report publishes %s", v, format))
			}
			published[format] = true
			dests = append(dests, Destination{Format: format, Publish: true})
			continue
		}
		switch {
		case ok && path == "" && r.publishes(format):
			return nil, r.usage(fmt.Sprintf("--report %q: give a path, or use --report %s to publish", v, format))
		case !ok || path == "":
			return nil, r.usage(fmt.Sprintf("--report %q: use FORMAT=PATH, for example json=vet.json", v))
		case !slices.Contains(r.Formats(), format):
			return nil, r.usage(fmt.Sprintf("--report %q: unknown format %q", v, format))
		case seen[path]:
			return nil, r.usage(fmt.Sprintf("--report %q: another --report writes %s", v, path))
		}
		seen[path] = true
		dests = append(dests, Destination{Format: format, Path: path})
	}
	return dests, nil
}

// Stdout reports whether the destination is stdout.
func (d Destination) Stdout() bool { return d.Path == "" && !d.Publish }

func (r Registry) publishes(format string) bool {
	i := slices.IndexFunc(r, func(s Spec) bool { return s.Name == format })
	return i >= 0 && r[i].Publishes
}

// Default returns the format of -o when the user sets none: table for
// rich mode, plain for plain mode and json for agent mode.
func Default(mode output.Mode) string {
	switch mode {
	case output.Agent:
		return "json"
	case output.Plain:
		return "plain"
	}
	return "table"
}

func (r Registry) usage(msg string) error {
	return usefulerror.NewUsefulError().
		WithCode(CodeOutput).
		WithHumanError(msg).
		WithHelp("Use one of these formats: " + strings.Join(r.Formats(), ", ") + ".").
		WithMsg(msg)
}
