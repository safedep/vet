package aitool

import (
	"context"
	"errors"
	"os"

	"github.com/safedep/dry/log"

	"github.com/safedep/vet/v2/internal/endpoint/inventory"
)

// DiscoveryConfig provides context for AI tool discovery.
type DiscoveryConfig struct {
	// HomeDir overrides the user home directory (for testing)
	HomeDir string

	// ProjectDir is the project root for project-level discovery.
	// Empty string means skip project-level discovery.
	ProjectDir string

	// Scope controls which scopes are active during discovery.
	// Nil means all scopes are enabled.
	Scope *DiscoveryScope

	// Files reads the files of the discovery. The zero value reads the disk
	// and follows each link.
	Files inventory.Files

	// OtherUser marks the home of a user other than the user that runs vet.
	// A discoverer then uses no state of the process for the home, such as
	// the commands on PATH.
	OtherUser bool

	// SecretWords are the words of endpoint.secret_words. They mark a flag,
	// a header or a URL query key of an MCP server as a secret, in addition
	// to the built-in words.
	SecretWords []string
}

// ScopeEnabled is a convenience method that checks whether the given scope
// is active in this config. Returns true when Scope is nil (all enabled).
func (c DiscoveryConfig) ScopeEnabled(scope inventory.Scope) bool {
	if c.Scope == nil {
		return true
	}
	return c.Scope.IsEnabled(scope)
}

// AIToolDiscovererFactory creates a reader given a config.
type AIToolDiscovererFactory func(config DiscoveryConfig) (AIToolReader, error)

type registryEntry struct {
	name    string
	factory AIToolDiscovererFactory
}

// Registry holds discoverer factories in registration order.
type Registry struct {
	entries []registryEntry
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// Register adds a discoverer factory to the registry.
func (r *Registry) Register(name string, factory AIToolDiscovererFactory) {
	r.entries = append(r.entries, registryEntry{name: name, factory: factory})
}

// Discover runs all registered discoverers and calls handler for each tool found.
// Discover redacts the secrets of each MCP server before handler gets it, so
// no discoverer has to. A factory error is logged and skipped. A discoverer
// error ends the run after the held agents reach the handler. A handler error
// ends the run at once. Discover holds back each coding agent until every
// discoverer has run. The install evidence of an agent (agent.installed,
// agent.evidence) comes from the CLI and extension items of later discoverers.
func (r *Registry) Discover(ctx context.Context, config DiscoveryConfig, handler AIToolHandlerFn) error {
	handler = redacting(newRedactor(config.SecretWords), handler)
	evidence := newInstallEvidence()
	var agents []*inventory.Item
	var handlerErr error

	collect := func(it *inventory.Item) error {
		// A discoverer can drop the error of the handler. A failed handler
		// still gets no more items.
		if handlerErr != nil {
			return handlerErr
		}
		if it != nil && it.Kind == inventory.KindCodingAgent {
			agents = append(agents, it)
			return nil
		}
		if it != nil {
			evidence.observe(it)
		}
		handlerErr = handler(it)
		return handlerErr
	}

	for _, entry := range r.entries {
		reader, err := entry.factory(config)
		if err != nil {
			log.Warnf("Failed to create discoverer %s: %v", entry.name, err)
			continue
		}

		if err := reader.EnumTools(ctx, collect); err != nil {
			// A failed handler gets no more items. After a failed
			// discoverer, the agents that came before it still reach the
			// handler, as they did before the registry held them back.
			if handlerErr != nil {
				return err
			}
			return errors.Join(err, emitAgents(agents, evidence, handler))
		}
	}
	if handlerErr != nil {
		return handlerErr
	}
	return emitAgents(agents, evidence, handler)
}

func redacting(rd redactor, handler AIToolHandlerFn) AIToolHandlerFn {
	return func(it *inventory.Item) error {
		rd.item(it)
		return handler(it)
	}
}

func emitAgents(agents []*inventory.Item, evidence *installEvidence, handler AIToolHandlerFn) error {
	for _, agent := range agents {
		evidence.enrich(agent)
		if err := handler(agent); err != nil {
			return err
		}
	}
	return nil
}

// DefaultRegistry returns a registry wired with all built-in discoverers.
func DefaultRegistry() *Registry {
	r := NewRegistry()

	// Config-based discoverers
	r.Register("claude_code_config", NewClaudeCodeDiscoverer)
	r.Register("claude_code_user_config", NewClaudeCodeUserConfigDiscoverer)
	r.Register("cursor_config", NewCursorDiscoverer)
	r.Register("windsurf_config", NewWindsurfDiscoverer)
	r.Register("antigravity_config", NewAntigravityDiscoverer)
	r.Register("vscode_config", NewVSCodeDiscoverer)
	r.Register("codex_config", NewCodexDiscoverer)
	r.Register("gemini_cli_config", NewGeminiDiscoverer)
	r.Register("copilot_cli_config", NewCopilotDiscoverer)
	r.Register("opencode_config", NewOpenCodeDiscoverer)
	r.Register("qwen_code_config", NewQwenCodeDiscoverer)
	r.Register("amp_config", NewAmpDiscoverer)
	r.Register("augment_config", NewAugmentDiscoverer)
	r.Register("kiro_config", NewKiroDiscoverer)
	r.Register("amazon_q_config", NewAmazonQConfigDiscoverer)
	r.Register("junie_config", NewJunieDiscoverer)
	r.Register("goose_config", NewGooseDiscoverer)
	r.Register("continue_config", NewContinueDiscoverer)
	r.Register("zed_config", NewZedDiscoverer)
	r.Register("cline_config", NewClineDiscoverer)
	r.Register("roo_code_config", NewRooCodeDiscoverer)

	// CLI tool discoverers
	r.Register("claude_code_cli", NewClaudeCLIDiscoverer)
	r.Register("cursor_cli", NewCursorCLIDiscoverer)
	r.Register("windsurf_cli", NewWindsurfCLIDiscoverer)
	r.Register("antigravity_cli", NewAntigravityCLIDiscoverer)
	r.Register("vscode_cli", NewVSCodeCLIDiscoverer)
	r.Register("aider", NewAiderDiscoverer)
	r.Register("gh_copilot", NewGhCopilotDiscoverer)
	r.Register("amazon_q", NewAmazonQDiscoverer)
	r.Register("codex_cli", NewCodexCLIDiscoverer)
	r.Register("gemini_cli", NewGeminiCLIDiscoverer)
	r.Register("copilot_cli", NewCopilotCLIDiscoverer)
	r.Register("opencode_cli", NewOpenCodeCLIDiscoverer)
	r.Register("qwen_code_cli", NewQwenCodeCLIDiscoverer)
	r.Register("amp_cli", NewAmpCLIDiscoverer)
	r.Register("augment_cli", NewAugmentCLIDiscoverer)

	// IDE extension discoverer
	r.Register("ide_extensions", NewAIExtensionDiscoverer)

	return r
}

// homeDirOf returns the home directory of a discovery: the configured one,
// else the home of the current user.
func homeDirOf(c DiscoveryConfig) (string, error) {
	if c.HomeDir != "" {
		return c.HomeDir, nil
	}
	return os.UserHomeDir()
}
