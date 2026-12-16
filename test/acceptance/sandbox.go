package acceptance

import (
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/rogpeppe/go-internal/testscript"
)

// LiveEnv turns on the live scripts.
const LiveEnv = "ACCEPTANCE_LIVE"

// Sandbox gives each script its own home and the XDG directories under
// it, so that no script reads or writes the host config, state, cache or
// keychain (acceptance suite design, section 3.2). testscript does not
// forward the host environment, so SAFEDEP_*, CLAUDECODE, AI_AGENT and CI
// are unset unless a script sets them.
func Sandbox(env *testscript.Env) error {
	home := filepath.Join(env.WorkDir, "home")
	dirs := map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		"XDG_CACHE_HOME":  filepath.Join(home, ".cache"),
		"XDG_DATA_HOME":   filepath.Join(home, ".local", "share"),
		"AppData":         filepath.Join(home, "AppData", "Roaming"),
		"LocalAppData":    filepath.Join(home, "AppData", "Local"),
	}
	for k, v := range dirs {
		if err := os.MkdirAll(v, 0o700); err != nil {
			return err
		}
		env.Setenv(k, v)
	}
	// Windows expands the ProgramData folder from SystemDrive. testscript
	// does not forward it, so without it the lookup of the managed source
	// fails and every machine counts as managed. A real Windows process
	// always has SystemDrive.
	if runtime.GOOS == "windows" {
		ForwardEnv(env, "SystemDrive")
	}
	// No script touches the host keychain. vet keeps the credentials in a
	// plaintext file under the sandbox home.
	env.Setenv("VET_CLOUD_KEYCHAIN_FILE", filepath.Join(home, "keychain.json"))
	// No script fetches the symbol bundle from its public host. A script
	// that tests the update sets the variable again.
	env.Setenv("VET_PLUGINS_CODEUSAGE_OPTIONS_SYMBOLS_UPDATE", "false")
	return nil
}

// systemDirs are the system folders of a Unix host. vet runs tools from
// them: on macOS it reads the machine id with /usr/sbin/ioreg. They hold no
// node or go of a user.
var systemDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// scriptTools are the host commands that the scripts run, other than vet.
var scriptTools = []string{"git", "sh", "bash", "docker", "jq"}

// windowsNodeCommands are the commands whose folder on PATH gives vet
// endpoint audit a global npm folder on Windows.
var windowsNodeCommands = []string{"node.exe", "npm.cmd"}

// SandboxPath returns the PATH of the scripts: the folder of vet, a folder
// of links to the host commands that the scripts run, and the system
// folders. The folder of a host command can hold node or go, so the PATH
// names the command and not its folder. vet endpoint audit then reads no
// package folder of the host, such as the global npm of node on PATH. A
// script that needs one puts it on PATH. Windows keeps the host PATH,
// because its system folders differ on each runner, less each folder that
// holds node or npm.
func SandboxPath(binDir, toolsDir, host string) (string, error) {
	sep := string(os.PathListSeparator)
	if runtime.GOOS == "windows" {
		return binDir + sep + withoutFoldersOf(host, windowsNodeCommands), nil
	}
	for _, tool := range scriptTools {
		p, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		if err := os.Symlink(p, filepath.Join(toolsDir, tool)); err != nil {
			return "", err
		}
	}
	return strings.Join(append([]string{binDir, toolsDir}, systemDirs...), sep), nil
}

// withoutFoldersOf returns the PATH list less each folder that holds one of
// the commands.
func withoutFoldersOf(list string, commands []string) string {
	var keep []string
	for _, dir := range filepath.SplitList(list) {
		if !slices.ContainsFunc(commands, func(c string) bool {
			info, err := os.Stat(filepath.Join(dir, c))
			return err == nil && info.Mode().IsRegular()
		}) {
			keep = append(keep, dir)
		}
	}
	return strings.Join(keep, string(os.PathListSeparator))
}

// vetBinary is the path of the vet binary under test.
var vetBinary string

// Condition answers the script conditions of the harness: unix, git,
// docker, root, live and cgo. cgo holds when the vet binary was built with
// CGO, which code analysis needs.
func Condition(cond string) (bool, error) {
	switch cond {
	case "cgo":
		return builtWithCGO(vetBinary)
	case "unix":
		return runtime.GOOS != "windows", nil
	case "git":
		_, err := exec.LookPath("git")
		return err == nil, nil
	case "docker":
		// A docker binary with no daemon cannot load an image.
		return exec.Command("docker", "info").Run() == nil, nil
	case "root":
		return runtime.GOOS != "windows" && os.Geteuid() == 0, nil
	case "live":
		return os.Getenv(LiveEnv) == "1", nil
	case "harness-version":
		return builtWithHarnessVersion(vetBinary)
	}
	return false, errUnknownCondition(cond)
}

func builtWithCGO(bin string) (bool, error) {
	if bin == "" {
		return false, nil
	}
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		return false, err
	}
	for _, s := range info.Settings {
		if s.Key == "CGO_ENABLED" {
			return s.Value == "1", nil
		}
	}
	return false, nil
}

type errUnknownCondition string

func (e errUnknownCondition) Error() string { return "unknown testscript condition " + string(e) }

// ForwardEnv copies host variables into the script environment.
func ForwardEnv(env *testscript.Env, keys ...string) {
	for _, key := range keys {
		if v, ok := os.LookupEnv(key); ok && v != "" {
			env.Setenv(key, v)
		}
	}
}

// HarnessVersion is the version of the binary that the harness builds. It
// has the form of a release build, with no v, so a script can check the
// release logic. A VET_BIN binary has its own version.
const HarnessVersion = "2.0.0-alpha.20260101000000"

// HarnessCommit is the commit of the harness build. The stub GitHub API
// names it for the tag of HarnessVersion.
const HarnessCommit = "1111111111111111111111111111111111111111"

func builtWithHarnessVersion(bin string) (bool, error) {
	if bin == "" {
		return false, nil
	}
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		return false, err
	}
	for _, s := range info.Settings {
		if s.Key == "-ldflags" {
			return strings.Contains(s.Value, "version.version="+HarnessVersion), nil
		}
	}
	return false, nil
}
