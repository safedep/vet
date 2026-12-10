// Package scan holds the "vet scan" command.
package scan

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/safedep/vet/v2/internal/app"
	"github.com/safedep/vet/v2/internal/config"
	"github.com/safedep/vet/v2/internal/runner"
	"github.com/safedep/vet/v2/report"
)

// New returns the "vet scan" command.
func New(a *app.App) *cobra.Command {
	var o runner.Options
	c := &cobra.Command{
		Use:   "scan [TARGET]",
		Short: "Scan a project, a repository, an image, an SBOM or a package",
		Long: `Scan finds supply chain risk in a target: a directory (the default is the
current directory), a git repository URL, a container image (oci://IMAGE or
an image .tar file), an SBOM file or a package URL (pkg:npm/name@1.0.0).

vet extracts the packages, checks them with SafeDep Insights and Threat Intel,
runs the controls, and applies the gate. A plain scan reports and exits 0.
--fail-on and --policy set a gate that exits 1 when it fails.

--packages selects where vet finds packages: declared (lockfiles and
manifests), installed (the packages on disk, such as node_modules and
site-packages) or all. A directory and a git URL default to declared, an
image to all.

--preset applies a set of config keys as a layer under the config file, the
environment and the flags. --preset cbom makes a crypto inventory: the crypto
profile nist-ir-8547, and no call to SafeDep.

--base-ref compares the target with a git ref and reports only what the
change adds. vet saves each scan, so "vet report show" renders it again
with no new scan, and an interrupted scan continues on the next run.`,
		Example: `  vet scan                            # Scan the current directory
  vet scan . --fail-on high           # Exit 1 on a high or critical finding
  vet scan . --policy default         # Apply the policy that vet policy init wrote
  vet scan . --base-ref origin/main   # Report only what the branch changes
  vet scan /srv/app --packages installed  # Scan the packages on disk
  vet scan . --preset cbom            # Make a crypto inventory with no call to SafeDep`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o.Target = "."
			if len(args) == 1 {
				o.Target = args[0]
			}
			return runner.Scan(cmd.Context(), a, o)
		},
	}
	f := c.Flags()
	f.StringVar(&o.BaseRef, "base-ref", "", "Report only the changes since this git ref")
	f.StringArrayVar(&o.Exclude, "exclude", nil, "Skip the paths that match this glob. Repeatable")
	f.StringVar(&o.Packages, "packages", "", "Where to find packages: declared, installed or all")
	f.StringVar(&o.Reach, "reach", "", "How far vet traces the code into a vulnerable package: off, import or function")
	f.StringArrayVar(&o.Entrypoints, "entrypoint", nil, "Start the call graph search also at this function, as cmd/app/main.go:main. Repeatable")
	f.BoolVar(&o.EntrypointsOnly, "entrypoints-only", false, "Start the call graph search only at the --entrypoint functions")
	f.StringVar(&o.Preset, "preset", "", "Apply a set of config keys under the config file: "+strings.Join(config.PresetNames(report.ScanKindScan), ", "))
	o.RegisterFlags(c)
	return c
}
