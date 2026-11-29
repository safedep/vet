package checks

import (
	"errors"
	"fmt"
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/container"
)

var evasiveModelArchive = check.Check{
	Info: check.Info{
		ID:    "evasive-model-archive",
		Title: "Model archive built to evade a scanner",
		Description: "A model file has a container shape that makes two readers see different files, or a wrapper that vet does not unpack. " +
			"The central directory of the zip and a local header give a different name, method or flag, the CRC does not match, two members have one name, or bytes come before the archive. " +
			"A scanner that reads the archive in one way misses the pickle that torch.load or Python's zipfile reads in the other way (CVE-2025-1944, CVE-2025-1945, CVE-2025-10156). " +
			"A 7z wrapper hides the model from vet, which does not unpack it, and no torch or joblib writer makes one. " +
			"joblib writes the xz and lzma wrappers itself, so vet reports a file in one of them as partly checked, not as built to evade. " +
			"MITRE ATLAS AML.T0011.000, MITRE ATT&CK T1027.",
		Remediation: "Do not load the file. Get the model in the safetensors format from its publisher, or ask the publisher why the archive has this shape.",
		Technique:   "evasive-model-archive",
		Grade:       check.Evasive,
	},
	Version: 1,
	Run:     runEvasiveModelArchive,
}

// evasiveWrappers are the wrappers that no model writer makes. joblib
// writes xz and lzma, so an xz or lzma wrapper only leaves the file partly
// checked: the container view gives a problem for each wrapper that vet
// does not unpack.
var evasiveWrappers = []artifact.Format{artifact.Format7z}

var anomalyTitles = map[string]string{
	"duplicate-name":      "Two members of the zip have one name, so two zip readers can load different members",
	"local-name-mismatch": "The local header of a zip member gives another name than the central directory",
	"encrypted-flag":      "A zip member has the encryption flag, which a scanner can stop at while torch.load ignores it",
	"flag-mismatch":       "The local header of a zip member gives other flags than the central directory",
	"method-mismatch":     "The local header of a zip member gives another compression method than the central directory",
	"crc-mismatch":        "The CRC of a zip member does not match its data, which a scanner can stop at while torch.load ignores it",
	"prepended-data":      "Bytes come before the zip, so a reader that starts at the end of the file finds the archive and a reader that starts at the front does not",
}

func runEvasiveModelArchive(in *check.Input) ([]check.Signal, error) {
	if !container.Applies(in.Part) {
		return nil, nil
	}
	a, err := container.Of(in.Views, in.Part)
	if errors.Is(err, view.ErrNotApplicable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []check.Signal
	if slices.Contains(evasiveWrappers, a.Format) {
		out = append(out, check.Signal{
			At:    check.At{Key: "wrapper:" + string(a.Format)},
			Title: fmt.Sprintf("The model file is wrapped in %s, which vet does not unpack", a.Format),
			Grade: check.Evasive, Proof: check.Structural,
		})
	}
	for _, x := range a.Anomalies {
		out = append(out, check.Signal{
			At:      check.At{Key: x.Kind + ":" + x.Entry},
			Title:   anomalyTitles[x.Kind],
			Visible: visibleAnomaly(x),
			Grade:   check.Evasive, Proof: check.Structural,
		})
	}
	return out, nil
}

func visibleAnomaly(x container.Anomaly) string {
	switch {
	case x.Entry == "":
		return x.Info
	case x.Info == "":
		return x.Entry
	}
	return x.Entry + ": " + x.Info
}
