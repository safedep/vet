package report

import (
	cloudreportv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/vet/cloudreport/v1"

	"github.com/safedep/vet/v2/internal/plugins/cloud/inventory"
	"github.com/safedep/vet/v2/report"
)

var (
	inventoryKinds = map[report.InventoryKind]cloudreportv1.InventoryItem_Kind{
		report.InventoryAITool:       cloudreportv1.InventoryItem_KIND_AI_TOOL,
		report.InventoryMCPServer:    cloudreportv1.InventoryItem_KIND_MCP_SERVER,
		report.InventorySkill:        cloudreportv1.InventoryItem_KIND_SKILL,
		report.InventoryEditorPlugin: cloudreportv1.InventoryItem_KIND_EDITOR_PLUGIN,
	}
	transports = map[string]cloudreportv1.InventoryItem_MCPServerDetail_Transport{
		"stdio":           cloudreportv1.InventoryItem_MCPServerDetail_TRANSPORT_STDIO,
		"sse":             cloudreportv1.InventoryItem_MCPServerDetail_TRANSPORT_SSE,
		"streamable_http": cloudreportv1.InventoryItem_MCPServerDetail_TRANSPORT_STREAMABLE_HTTP,
	}
)

// inventoryItem maps an inventory item. The scanner already removes the
// secret values from the arguments and the URLs of an MCP server.
func inventoryItem(it *report.InventoryItem) *cloudreportv1.InventoryItem {
	b := cloudreportv1.InventoryItem_builder{
		Kind: inventoryKinds[it.Kind], Name: it.Name, Version: it.Version, Path: it.Path, Client: it.Client,
		Scope: inventory.Scope(it.Scope), Type: inventory.ItemKind(it.Type), Identity: it.Identity, Source: it.Source,
		Change: changes[it.Change], Details: it.Details,
	}
	if u := it.User; u != nil {
		b.User = cloudreportv1.InventoryItem_User_builder{Name: u.Name, Uid: u.UID}.Build()
	}
	if it.Enabled != nil {
		b.Enablement = cloudreportv1.InventoryItem_ENABLEMENT_DISABLED
		if *it.Enabled {
			b.Enablement = cloudreportv1.InventoryItem_ENABLEMENT_ENABLED
		}
	}
	switch {
	case it.MCPServer != nil:
		m := it.MCPServer
		b.McpServer = cloudreportv1.InventoryItem_MCPServerDetail_builder{
			Transport: transports[m.Transport], Command: m.Command, Args: m.Args, Url: m.URL,
			EnvNames: m.EnvNames, HeaderNames: m.HeaderNames, AllowedTools: m.AllowedTools, AllowedResources: m.AllowedResources,
			ArgCount: uint32(len(m.Args)), EnvNameCount: uint32(len(m.EnvNames)), HeaderNameCount: uint32(len(m.HeaderNames)),
			AllowedToolCount: uint32(len(m.AllowedTools)), AllowedResourceCount: uint32(len(m.AllowedResources)),
		}.Build()
	case it.Agent != nil:
		a := it.Agent
		b.Agent = cloudreportv1.InventoryItem_AgentDetail_builder{
			PermissionMode: a.PermissionMode, Model: a.Model, InstructionFiles: a.InstructionFiles,
			ApiKeyEnvName: a.APIKeyEnvName, InstructionFileCount: uint32(len(a.InstructionFiles)),
		}.Build()
	case it.Extension != nil:
		e := it.Extension
		b.Extension = cloudreportv1.InventoryItem_ExtensionDetail_builder{Ide: e.IDE, Ecosystem: e.Ecosystem.Proto(), Package: e.Package}.Build()
	}
	return b.Build()
}
