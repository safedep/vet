package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safedep/vet/v2/finding"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/checks"
	"github.com/safedep/vet/v2/plugin/plugintest"
)

// TestPickleFindings runs the built-in pickle checks through the control
// and checks the severity and the confidence that FOU-705 sets for each
// grade.
func TestPickleFindings(t *testing.T) {
	cases := []struct {
		name string
		path string
		data string
		want []string
	}{
		{
			"a pickle that runs code", "model.pkl", "\x80\x02cos\nsystem\nX\x02\x00\x00\x00id\x85R.",
			[]string{"unsafe-pickle critical high The pickle stream imports os.system and calls it on load"},
		},
		{
			"a method reference", "model.pkl", "\x80\x02cbuiltins\ngetattr\nccollections\nOrderedDict\nX\x08\x00\x00\x00fromkeys\x86R.",
			[]string{"unsafe-pickle low medium The pickle stream fetches the method fromkeys of collections.OrderedDict with getattr"},
		},
		{
			"a 7z wrapper", "model.pt", "7z\xbc\xaf\x27\x1c\x00\x04",
			[]string{"evasive-model-archive high high The model file is wrapped in 7z, which vet does not unpack", "model-partly-checked medium high vet checked only part of the model file: pickle-container split of model.pt: vet does not unpack the 7z wrapper, so it did not check what the wrapper holds"},
		},
		{
			"an xz wrapper that joblib writes", "model.joblib", "\xfd7zXZ\x00\x00\x04",
			[]string{"model-partly-checked medium high vet checked only part of the model file: pickle-container split of model.joblib: vet does not unpack the xz wrapper, so it did not check what the wrapper holds"},
		},
		{"a clean state dict", "model.pkl", "\x80\x02ccollections\nOrderedDict\n)R.", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newControl(checks.All())
			require.NoError(t, err)
			var got []string
			for _, f := range plugintest.TestControl(t, c, manifest(tc.path, tc.data), nil) {
				assert.Equal(t, finding.FamilyModel, f.Family)
				got = append(got, f.ControlID+" "+string(f.Severity)+" "+string(f.Confidence)+" "+f.Title)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestEvidenceNamesOffsetZero checks a protocol 0 pickle whose first
// opcode imports os.system. The evidence names offset 0 of the file.
func TestEvidenceNamesOffsetZero(t *testing.T) {
	c, err := newControl(checks.All())
	require.NoError(t, err)
	fs := plugintest.TestControl(t, c, manifest("model.pkl", "cos\nsystem\n(S'id'\ntR."), nil)
	require.Len(t, fs, 1)
	assert.Equal(t, "part model.pkl, key os.system, offset 0 of the file", fs[0].Evidence[0].Summary)
}

// TestCheckSeverityNamesRealChecks keeps the severity table in step with
// the checks. A renamed check would else lose its override with no test
// to fail.
func TestCheckSeverityNamesRealChecks(t *testing.T) {
	infos := map[string]check.Info{}
	for _, c := range checks.All() {
		infos[c.Info.ID] = c.Info
	}
	for id, grades := range checkSeverity {
		info, ok := infos[id]
		require.True(t, ok, "checkSeverity names %s, which is not a check of checks.All", id)
		for g := range grades {
			assert.True(t, g.Within(info.MaxGrade), "checkSeverity gives %s the grade %s, which the check never gives", id, g)
		}
	}
	for g := range gradeSeverity {
		assert.True(t, g.Valid(), g)
	}
}
