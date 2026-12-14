package aitool

import (
	"path/filepath"

	"github.com/safedep/dry/log"
	"gopkg.in/yaml.v3"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
)

const (
	gooseApp        = "goose"
	gooseAppDisplay = "Goose"
)

// gooseExtension is one entry under "extensions" in the config.yaml of
// Goose. Goose calls an MCP server an extension. env_keys names the
// variables that Goose reads from the keyring or the environment at start.
type gooseExtension struct {
	Type    string         `yaml:"type"`
	Cmd     string         `yaml:"cmd"`
	Args    []string       `yaml:"args"`
	Envs    map[string]any `yaml:"envs"`
	EnvKeys []string       `yaml:"env_keys"`
	URI     string         `yaml:"uri"`
	Headers map[string]any `yaml:"headers"`
	Enabled *bool          `yaml:"enabled"`
}

type gooseConfig struct {
	Extensions map[string]gooseExtension `yaml:"extensions"`
}

// gooseMCPExtensionTypes are the extension types of an external MCP server.
// The other types, such as builtin, platform and frontend, run in Goose.
var gooseMCPExtensionTypes = map[string]bool{
	"stdio":           true,
	"sse":             true,
	"streamable_http": true,
}

// NewGooseDiscoverer creates a Goose (Block) config discoverer.
func NewGooseDiscoverer(config DiscoveryConfig) (AIToolReader, error) {
	homeDir, err := homeDirOf(config)
	if err != nil {
		return nil, err
	}

	// ~/.config/goose on Linux and macOS, %APPDATA%\Block\goose\config on Windows.
	gooseDirs := []string{
		filepath.Join(homeDir, ".config", "goose"),
		appDataPath(config, homeDir, "Block", "goose", "config"),
	}

	// The official CLI installer puts goose here on macOS and Linux.
	gooseCLIPath := filepath.Join(homeDir, ".local", "bin", "goose")

	var configPaths []string
	for _, dir := range gooseDirs {
		if dir != "" {
			configPaths = append(configPaths, filepath.Join(dir, "config.yaml"))
		}
	}

	return newMCPAppDiscoverer(config, mcpAppSpec{
		app:              gooseApp,
		appDisplay:       gooseAppDisplay,
		agentMarkers:     gooseDirs,
		installMarkers:   []string{gooseCLIPath},
		systemMCPPaths:   configPaths,
		instructionFiles: []string{".goosehints"},
		parse:            parseGooseConfig,
	}), nil
}

func parseGooseConfig(files inventory.Files, path string) (*mcpAppConfig, error) {
	data, err := files.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg gooseConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		log.Warnf("Failed to parse Goose config file %s: %v", path, err)
		return nil, err
	}

	servers := make(map[string]mcpServerEntry, len(cfg.Extensions))
	for name, ext := range cfg.Extensions {
		if !gooseMCPExtensionTypes[ext.Type] {
			continue
		}

		env := make(map[string]any, len(ext.Envs)+len(ext.EnvKeys))
		for k, v := range ext.Envs {
			env[k] = v
		}
		for _, k := range ext.EnvKeys {
			env[k] = nil
		}

		entry := mcpServerEntry{
			Type:    ext.Type,
			Command: ext.Cmd,
			Args:    ext.Args,
			Env:     env,
			URL:     ext.URI,
			Headers: ext.Headers,
		}
		if ext.Enabled != nil {
			disabled := !*ext.Enabled
			entry.Disabled = &disabled
		}
		servers[name] = entry
	}

	return &mcpAppConfig{MCPServers: servers}, nil
}
