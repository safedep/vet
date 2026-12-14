package aitool

import (
	"encoding/json"
	"maps"
	"sort"
	"strings"

	"github.com/safedep/dry/log"
	"github.com/tidwall/jsonc"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
)

// mcpServerEntry represents a single MCP server entry in an app config file.
// This format is shared across Claude Code, Cursor, and Windsurf. Windsurf uses
// "serverUrl" instead of "url" for remote servers. Gemini CLI and Qwen Code use
// "httpUrl" for a streamable HTTP server. resolvedURL() normalizes these.
type mcpServerEntry struct {
	Command      string         `json:"command,omitempty"`
	Args         []string       `json:"args,omitempty"`
	URL          string         `json:"url,omitempty"`
	ServerURL    string         `json:"serverUrl,omitempty"`
	HTTPURL      string         `json:"httpUrl,omitempty"`
	Type         string         `json:"type,omitempty"`
	Env          map[string]any `json:"env,omitempty"`
	Headers      map[string]any `json:"headers,omitempty"`
	Disabled     *bool          `json:"disabled,omitempty"`
	AllowedTools []string       `json:"allowedTools,omitempty"`
}

// resolvedURL returns the effective URL, preferring URL over ServerURL and HTTPURL.
func (e mcpServerEntry) resolvedURL() string {
	if e.URL != "" {
		return e.URL
	}
	if e.ServerURL != "" {
		return e.ServerURL
	}
	return e.HTTPURL
}

// mcpAppConfig represents an application's JSON config file containing
// MCP servers. The Permissions and Model fields are used by Claude Code;
// other apps ignore them during JSON unmarshaling.
// VS Code (and Antigravity project files) use "servers" as the top-level key
// instead of "mcpServers"; both are read and merged during emit.
type mcpAppConfig struct {
	MCPServers  map[string]mcpServerEntry `json:"mcpServers,omitempty"`
	Servers     map[string]mcpServerEntry `json:"servers,omitempty"`
	Permissions map[string]any            `json:"permissions,omitempty"`
	Model       string                    `json:"model,omitempty"`
}

// parseMCPAppConfig reads and parses a JSON config file that contains mcpServers.
func parseMCPAppConfig(files inventory.Files, path string) (*mcpAppConfig, error) {
	data, err := files.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg mcpAppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Warnf("Failed to parse config file %s: %v", path, err)
		return nil, err
	}

	return &cfg, nil
}

// parseJSONCFile reads a JSON file that can hold comments and trailing
// commas (JSONC) into v. Zed, OpenCode and Amp write such settings files.
func parseJSONCFile(files inventory.Files, path string, v any) error {
	data, err := files.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(jsonc.ToJSON(data), v); err != nil {
		log.Warnf("Failed to parse config file %s: %v", path, err)
		return err
	}
	return nil
}

// detectTransport determines the MCP transport from a server entry.
// An explicit "type" field takes priority over heuristics.
func detectTransport(entry mcpServerEntry) inventory.Transport {
	// Explicit type declaration takes precedence
	switch strings.ReplaceAll(strings.ToLower(entry.Type), "-", "_") {
	case "sse":
		return inventory.TransportSSE
	case "streamable_http", "http":
		return inventory.TransportStreamableHTTP
	case "stdio", "local":
		return inventory.TransportStdio
	}

	// Fall back to heuristics from command/url presence
	if entry.Command != "" {
		return inventory.TransportStdio
	}
	if entry.HTTPURL != "" && entry.URL == "" && entry.ServerURL == "" {
		return inventory.TransportStreamableHTTP
	}
	if u := entry.resolvedURL(); u != "" {
		if strings.Contains(u, "/sse") {
			return inventory.TransportSSE
		}
		return inventory.TransportStreamableHTTP
	}
	return inventory.TransportStdio
}

// emitMCPServers creates and emits an item for each MCP server in a config.
// Entries from "mcpServers" and "servers" are merged; "mcpServers" takes precedence
// when the same name appears in both.
func emitMCPServers(cfg *mcpAppConfig, configPath string, scope inventory.Scope, app, appDisplay string, handler AIToolHandlerFn) error {
	merged := make(map[string]mcpServerEntry, len(cfg.MCPServers)+len(cfg.Servers))
	maps.Copy(merged, cfg.Servers)
	maps.Copy(merged, cfg.MCPServers)
	for _, name := range sortedKeys(merged) {
		entry := merged[name]

		item := newItem(inventory.KindMCPServer, scope, app, appDisplay, name, configPath)
		item.MCPServer = &inventory.MCPServerDetail{
			Transport:    detectTransport(entry),
			Command:      entry.Command,
			Args:         SanitizeArgs(entry.Args),
			URL:          SanitizeURL(entry.resolvedURL()),
			EnvVarNames:  sortedMapKeys(entry.Env),
			HeaderNames:  sortedMapKeys(entry.Headers),
			AllowedTools: entry.AllowedTools,
		}

		if entry.Disabled != nil {
			enabled := !*entry.Disabled
			item.Enabled = &enabled
		}

		if err := handler(item); err != nil {
			return err
		}
	}
	return nil
}

// claudeProjectEntry represents one entry under the "projects" key in
// ~/.claude.json. Each key is an absolute project path.
type claudeProjectEntry struct {
	MCPServers         map[string]mcpServerEntry `json:"mcpServers"`
	DisabledMCPServers []string                  `json:"disabledMcpServers"`
}

// claudeUserConfigFile represents the structure of ~/.claude.json that is
// relevant for MCP discovery. The file contains many other fields; they are
// ignored during unmarshaling.
type claudeUserConfigFile struct {
	MCPServers map[string]mcpServerEntry     `json:"mcpServers"`
	Projects   map[string]claudeProjectEntry `json:"projects"`
}

// parseClaudeUserConfigFile reads and parses ~/.claude.json into the fields
// relevant for MCP discovery.
func parseClaudeUserConfigFile(files inventory.Files, path string) (*claudeUserConfigFile, error) {
	data, err := files.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg claudeUserConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Warnf("Failed to parse Claude user config file %s: %v", path, err)
		return nil, err
	}
	return &cfg, nil
}

// projectEntryToMCPConfig converts a claudeProjectEntry into an mcpAppConfig,
// applying the per-project disabledMcpServers list by setting Disabled=true on
// each affected entry. This lets emitMCPServers set Enabled=false correctly.
func projectEntryToMCPConfig(entry claudeProjectEntry) *mcpAppConfig {
	disabled := make(map[string]bool, len(entry.DisabledMCPServers))
	for _, n := range entry.DisabledMCPServers {
		disabled[n] = true
	}
	servers := make(map[string]mcpServerEntry, len(entry.MCPServers))
	for name, srv := range entry.MCPServers {
		if disabled[name] {
			t := true
			srv.Disabled = &t
		}
		servers[name] = srv
	}
	return &mcpAppConfig{MCPServers: servers}
}

// parsePluginMCPConfig reads a plugin cache .mcp.json. It tries the standard
// mcpServers-wrapped format first; when that yields no servers it falls back
// to the bare map[name]entry format used by some plugins.
func parsePluginMCPConfig(files inventory.Files, path string) (*mcpAppConfig, error) {
	cfg, err := parseMCPAppConfig(files, path)
	if err != nil {
		return nil, err
	}
	if len(cfg.MCPServers) > 0 {
		return cfg, nil
	}
	return parseMCPBareConfig(files, path)
}

// parseMCPBareConfig reads a JSON file where server entries sit at the top
// level (no mcpServers wrapper). This format appears in Claude Code plugin
// cache .mcp.json files from some plugin publishers.
func parseMCPBareConfig(files inventory.Files, path string) (*mcpAppConfig, error) {
	data, err := files.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries map[string]mcpServerEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		log.Warnf("Failed to parse bare MCP config file %s: %v", path, err)
		return nil, err
	}
	return &mcpAppConfig{MCPServers: entries}, nil
}

// sortedKeys returns the keys of a map in sorted order for deterministic output.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// sortedMapKeys returns the sorted keys of a map[string]any.
func sortedMapKeys(m map[string]any) []string {
	if len(m) == 0 {
		return nil
	}
	return sortedKeys(m)
}
