package aitool

import (
	"context"
	"os"
	"path/filepath"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
)

const (
	antigravityApp        = "antigravity"
	antigravityAppDisplay = "Antigravity"
)

type antigravityDiscoverer struct {
	homeDir string
	config  DiscoveryConfig
}

// NewAntigravityDiscoverer creates an Antigravity config discoverer.
func NewAntigravityDiscoverer(config DiscoveryConfig) (AIToolReader, error) {
	homeDir := config.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil, err
		}
	}
	return &antigravityDiscoverer{
		homeDir: homeDir,
		config:  config,
	}, nil
}

func (d *antigravityDiscoverer) Name() string { return "Antigravity Config" }
func (d *antigravityDiscoverer) App() string  { return antigravityApp }

func (d *antigravityDiscoverer) EnumTools(_ context.Context, handler AIToolHandlerFn) error {
	if !d.config.ScopeEnabled(inventory.ScopeSystem) {
		return nil
	}

	// ~/.gemini/antigravity/mcp_config.json holds global MCP server config.
	systemMCPPath := filepath.Join(d.homeDir, ".gemini", "antigravity", "mcp_config.json")
	if cfg, err := parseMCPAppConfig(d.config.Files, systemMCPPath); err == nil {
		if err := emitMCPServers(cfg, systemMCPPath, inventory.ScopeSystem, antigravityApp, antigravityAppDisplay, handler); err != nil {
			return err
		}
	}

	// Emit coding_agent for the first known Antigravity data directory found.
	// Linux/macOS: ~/.antigravity (legacy), ~/.config/Antigravity (XDG config),
	// ~/.local/share/antigravity (XDG data).
	// Windows: %APPDATA%\Antigravity, %LOCALAPPDATA%\Antigravity.
	agDirs := []string{
		filepath.Join(d.homeDir, ".antigravity"),
		filepath.Join(d.homeDir, ".config", "Antigravity"),
		filepath.Join(d.homeDir, ".local", "share", "antigravity"),
		appDataPath(d.config, d.homeDir, "Antigravity"),
		localAppDataPath(d.config, d.homeDir, "Antigravity"),
	}
	for _, dir := range agDirs {
		if dir == "" {
			continue
		}
		info, err := d.config.Files.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		agent := newItem(inventory.KindCodingAgent, inventory.ScopeSystem, antigravityApp, antigravityAppDisplay, "Antigravity", dir)
		agent.Agent = &inventory.AgentDetail{}

		if err := handler(agent); err != nil {
			return err
		}
		break
	}

	return nil
}
