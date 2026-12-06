package readers

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/safedep/vet/pkg/models"
	"github.com/safedep/vet/pkg/parser"
)

// mavenResolutionAvailable resolves a fixture pom.xml through the same parser
// the directory reader uses, and reports whether Maven dependency resolution
// is currently working. It returns false when Maven Central is unreachable or
// rate-limiting (HTTP 429) - an external, non-deterministic condition (CI
// runners share egress IPs frequently throttled by Maven Central) that should
// not turn the build red. Cases that enumerate a pom.xml are skipped in that
// situation. Doing a full resolution (rather than a single HTTP probe) makes
// the signal representative of what the test cases actually do, so we don't run
// the cases only to have the resolution burst fail partway.
func mavenResolutionAvailable() bool {
	const pom = "./fixtures/java-multi/pom.xml"

	p, err := parser.FindParser(pom, "pom.xml")
	if err != nil {
		return true // cannot probe; let the test run and report the real error
	}

	if _, err := p.Parse(pom); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "failed to fetch Maven project") ||
			strings.Contains(msg, "failed to load parent from remote") ||
			strings.Contains(msg, "Maven registry query") {
			return false
		}
	}

	return true
}

// dirContainsPomXML reports whether the fixture directory has a pom.xml, which
// means enumerating it requires live Maven dependency resolution.
func dirContainsPomXML(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "pom.xml"))
	return err == nil
}

func TestNewDirectoryReader(t *testing.T) {
	cases := []struct {
		name       string
		path       string
		exclusions []string

		err error
	}{
		{
			"Directory exists",
			"./fixtures/java",
			[]string{},
			nil,
		},
		{
			"Directory does not exists",
			"./fixtures/does.not.exists",
			[]string{},
			nil,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewDirectoryReader(DirectoryReaderConfig{
				Path:       test.path,
				Exclusions: test.exclusions,
			})
			assert.Equal(t, test.err, err)
		})
	}
}

func TestDirectoryReaderEnumPackages(t *testing.T) {
	cases := []struct {
		name string

		// Input
		path       string
		exclusions []string

		// Output
		appName       string
		manifestCount int
		packageCounts []int

		// Callback return value
		cbRet error

		// Test target return value
		err error
	}{
		{
			"Directory enumeration with one manifest",
			"./fixtures/java",
			[]string{},
			"java",
			1,
			[]int{3},
			nil,
			nil,
		},
		{
			"Directory enumeration with multiple manifests",
			"./fixtures/java-multi",
			[]string{},
			"java-multi",
			2,
			// for pom.xml we have 4 dependencies = 1 Direct + 3 Transitive Dependencies
			// Since It's not a lockfile, these transitive dependencies are calculated at runtime
			[]int{3, 4},
			nil,
			nil,
		},
		{
			"Directory enumeration with multiple manifests including invalid",
			"./fixtures/multi-with-invalid",
			[]string{},
			"multi-with-invalid",
			2,
			// for pom.xml we have 4 dependencies = 1 Direct + 3 Transitive Dependencies
			// Since It's not a lockfile, these transitive dependencies are calculated at runtime
			[]int{4, 13},
			nil,
			nil,
		},
		{
			"Directory enumeration with exclusion patterns",
			"./fixtures/multi-with-invalid",
			[]string{"**/requirements.txt"},
			"multi-with-invalid",
			1,
			// for pom.xml we have 4 dependencies = 1 Direct + 3 Transitive Dependencies
			// Since It's not a lockfile, these transitive dependencies are calculated at runtime
			[]int{4},
			nil,
			nil,
		},
		{
			"Directory enumeration must stop if callback returns error",
			"./fixtures/multi-with-invalid",
			[]string{},
			"multi-with-invalid",
			1,
			// for pom.xml we have 4 dependencies = 1 Direct + 3 Transitive Dependencies
			// Since It's not a lockfile, these transitive dependencies are calculated at runtime
			[]int{4},
			errors.New("callback error"),
			errors.New("callback error"),
		},
		{
			"Directory does not exists",
			"./fixtures/does.not.exist",
			[]string{},
			"does.not.exist",
			0,
			[]int{0},
			nil,
			errors.New("lstat ./fixtures/does.not.exist: no such file or directory"),
		},
	}

	mavenOK := mavenResolutionAvailable()

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if !mavenOK && dirContainsPomXML(test.path) {
				t.Skipf("skipping: Maven Central unavailable or rate-limited; %s requires live pom.xml resolution", test.path)
			}

			reader, _ := NewDirectoryReader(DirectoryReaderConfig{
				Path:       test.path,
				Exclusions: test.exclusions,
			})
			assert.NotNil(t, reader)

			appName, err := reader.ApplicationName()
			assert.Nil(t, err)
			assert.Equal(t, test.appName, appName)

			manifestCount := 0
			err = reader.EnumManifests(func(m *models.PackageManifest,
				pr PackageReader,
			) error {
				assert.NotNil(t, m)
				assert.NotNil(t, pr)

				assert.Equal(t, test.packageCounts[manifestCount], len(m.Packages))

				manifestCount += 1
				err := pr.EnumPackages(func(pkg *models.Package) error {
					assert.NotNil(t, pkg)
					return nil
				})
				assert.Nil(t, err)

				return test.cbRet
			})

			if test.err != nil {
				assert.ErrorContains(t, test.err, err.Error())
			} else {
				assert.Nil(t, err)
			}

			assert.Equal(t, test.manifestCount, manifestCount)
		})
	}
}

func TestDirectoryReaderContinuesAfterExcludedFile(t *testing.T) {
	cases := []struct {
		name         string
		directory    string
		excludedName string
		patterns     []string
	}{
		{
			name:         "excluded file in root",
			excludedName: "README.md",
			patterns:     []string{"**/*.md"},
		},
		{
			name:         "excluded file before manifest in subdirectory",
			directory:    "nested",
			excludedName: "a.log",
			patterns:     []string{"**/*.log"},
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			manifestDir := root
			if test.directory != "" {
				manifestDir = filepath.Join(root, test.directory)
				assert.NoError(t, os.Mkdir(manifestDir, 0o755))
			}

			excludedPath := filepath.Join(manifestDir, test.excludedName)
			assert.NoError(t, os.WriteFile(excludedPath, []byte("ignored"), 0o644))
			manifestPath := filepath.Join(manifestDir, "requirements.txt")
			assert.NoError(t, os.WriteFile(manifestPath, []byte("requests==2.31.0\n"), 0o644))

			reader, err := NewDirectoryReader(DirectoryReaderConfig{
				Path:       root,
				Exclusions: test.patterns,
			})
			assert.NoError(t, err)

			manifestCount := 0
			err = reader.EnumManifests(func(_ *models.PackageManifest, _ PackageReader) error {
				manifestCount++
				return nil
			})
			assert.NoError(t, err)
			assert.Equal(t, 1, manifestCount)
		})
	}
}

func TestDirectoryReaderExcludedPath(t *testing.T) {
	cases := []struct {
		name         string
		patterns     []string
		matchInput   string
		noMatchInput string
	}{
		{
			"Keyword match",
			[]string{"file.txt"},
			"file.txt",
			"file.json",
		},
		{
			"Wildcard match",
			[]string{"file*"},
			"file.json",
			"not.json",
		},
		{
			"match json in specific recursive subdirectory",
			[]string{"docs/a/**/*.json"},
			"docs/a/sample.json",
			"docs/b/sample.json",
		},
		{
			"match full path json in specific recursive subdirectory",
			[]string{"**/docs/a/**/*.json"},
			"/a/b/docs/a/sample.json",
			"/a/b/docs/b/sample.json",
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			m := newPathExclusionMatcher(test.patterns)

			var ret bool
			ret = m.Match(test.matchInput)
			assert.True(t, ret)

			ret = m.Match(test.noMatchInput)
			assert.False(t, ret)
		})
	}
}
