package inventory

import (
	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/dry/log"
	"google.golang.org/protobuf/proto"

	endpointinventory "github.com/safedep/vet/v2/internal/endpoint/inventory"
	"github.com/safedep/vet/v2/internal/plugins/internal/egress"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/report"
)

// event is a vet event and the user whose home directory holds its item.
type event struct {
	vet  *controltowerv1pb.VetInventoryEvent
	user *report.InventoryUser
}

// events maps an audit to its events: one for each item, then the summary.
// A record of a scan that is not an endpoint scan has no type, so the
// syncer does not send it. packages is the number of package versions that
// the audit found, which the summary counts.
//
// vet sends no error event. A scanner that fails writes a log line, not a
// diagnostic, and the other diagnostics of a scan, such as an enricher
// warning, are not errors of the inventory.
func events(a Audit, packages int) []event {
	out := make([]event, 0, len(a.Items)+1)
	counts := map[string]uint32{}
	for i := range a.Items {
		it := &a.Items[i]
		kind, ok := kinds[it.Type]
		if !ok {
			log.Debugf("inventory sync: skip %s %q with no type", it.Kind, it.Name)
			continue
		}
		counts[kind.String()]++
		out = append(out, event{vet: controltowerv1pb.VetInventoryEvent_builder{
			EventType:    controltowerv1pb.VetInventoryEventType_VET_INVENTORY_EVENT_TYPE_ITEM_OBSERVED,
			ItemObserved: itemOf(it, kind),
		}.Build(), user: it.User})
	}
	if packages > 0 {
		counts[controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_PACKAGE.String()] = uint32(packages)
	}
	var total uint32
	for _, n := range counts {
		total += n
	}
	out = append(out, event{vet: controltowerv1pb.VetInventoryEvent_builder{
		EventType: controltowerv1pb.VetInventoryEventType_VET_INVENTORY_EVENT_TYPE_SCAN_SUMMARY,
		ScanSummary: controltowerv1pb.VetInventoryEvent_ScanSummary_builder{
			TotalObserved: total, Completed: true, PerKindCounts: counts,
		}.Build(),
	}.Build()})
	return out
}

// maxLocationBytes caps the locations of one sighting, so that a batch of
// 100 events stays under the 4 MiB message limit of SafeDep Cloud. The
// location count keeps the total.
const maxLocationBytes = 32 << 10

// maxLocations is the most locations that one sighting holds.
const maxLocations = 100

// sightingEvent maps a sighting of the audit scope user to its event.
func sightingEvent(s sighting, scope string) *controltowerv1pb.VetInventoryEvent {
	var locs []*location
	size := 0
	for _, l := range s.locations[:min(len(s.locations), maxLocations)] {
		size += proto.Size(l)
		if size > maxLocationBytes {
			break
		}
		locs = append(locs, l)
	}
	pkg := s.wire.GetPackage()
	return controltowerv1pb.VetInventoryEvent_builder{
		EventType: controltowerv1pb.VetInventoryEventType_VET_INVENTORY_EVENT_TYPE_ITEM_OBSERVED,
		ItemObserved: controltowerv1pb.VetInventoryEvent_ItemObserved_builder{
			Kind:         controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_PACKAGE,
			ItemIdentity: endpointinventory.PackageItemIdentity(s.id.Ecosystem, pkg.GetName(), s.wire.GetVersion(), scope),
			Name:         pkg.GetName(),
			Package: controltowerv1pb.VetInventoryEvent_PackageDetail_builder{
				PackageVersion: s.wire, Reason: s.reason, Locations: locs,
				LocationCount: uint32(len(s.locations)), AuditScopeUser: scope,
			}.Build(),
		}.Build(),
	}.Build()
}

var kinds = map[report.InventoryType]controltowerv1pb.InventoryItemKind{
	report.InventoryTypeMCPServer:        controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_MCP_SERVER,
	report.InventoryTypeCodingAgent:      controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_CODING_AGENT,
	report.InventoryTypeAIExtension:      controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_AI_EXTENSION,
	report.InventoryTypeCLITool:          controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_CLI_TOOL,
	report.InventoryTypeProjectConfig:    controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_PROJECT_CONFIG,
	report.InventoryTypeBrowserExtension: controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_BROWSER_EXTENSION,
	report.InventoryTypeIDEExtension:     controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_IDE_EXTENSION,
	report.InventoryTypeAgentPlugin:      controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_AGENT_PLUGIN,
	report.InventoryTypeSkill:            controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_AGENT_SKILL,
}

func itemOf(it *report.InventoryItem, kind controltowerv1pb.InventoryItemKind) *controltowerv1pb.VetInventoryEvent_ItemObserved {
	b := controltowerv1pb.VetInventoryEvent_ItemObserved_builder{
		Kind: kind, ItemIdentity: it.Identity, SourceId: it.Source, Name: it.Name, App: it.Client,
		Scope: Scope(it.Scope), ConfigPath: it.Path, Enabled: it.Enabled, Metadata: it.Details,
	}
	// Control-tower rejects an event whose kind has no detail of its own,
	// and an event with the detail of another kind.
	switch kind {
	case controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_MCP_SERVER:
		b.McpServer = mcpOf(it.MCPServer)
	case controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_CODING_AGENT:
		b.Agent = agentOf(it)
	case controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_IDE_EXTENSION, controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_AI_EXTENSION:
		b.IdeExtension = extensionOf(it)
	}
	return b.Build()
}

// ItemKind returns the SafeDep Cloud kind of an inventory type, or
// INVENTORY_ITEM_KIND_UNSPECIFIED for a type with no kind. The inventory
// sync and the cloud report name a type the same way.
func ItemKind(t report.InventoryType) controltowerv1pb.InventoryItemKind { return kinds[t] }

// Scope returns the SafeDep Cloud scope of an inventory scope.
func Scope(s string) controltowerv1pb.InventoryScope {
	switch s {
	case "system":
		return controltowerv1pb.InventoryScope_INVENTORY_SCOPE_SYSTEM
	case "project":
		return controltowerv1pb.InventoryScope_INVENTORY_SCOPE_PROJECT
	}
	return controltowerv1pb.InventoryScope_INVENTORY_SCOPE_UNSPECIFIED
}

var transports = map[string]controltowerv1pb.VetInventoryEvent_MCPServerDetail_Transport{
	"stdio":           controltowerv1pb.VetInventoryEvent_MCPServerDetail_TRANSPORT_STDIO,
	"sse":             controltowerv1pb.VetInventoryEvent_MCPServerDetail_TRANSPORT_SSE,
	"streamable_http": controltowerv1pb.VetInventoryEvent_MCPServerDetail_TRANSPORT_STREAMABLE_HTTP,
}

func mcpOf(m *report.InventoryMCP) *controltowerv1pb.VetInventoryEvent_MCPServerDetail {
	if m == nil {
		return controltowerv1pb.VetInventoryEvent_MCPServerDetail_builder{}.Build()
	}
	return controltowerv1pb.VetInventoryEvent_MCPServerDetail_builder{
		Transport: transports[m.Transport], Command: m.Command, Args: m.Args, Url: m.URL,
		EnvVarNames: m.EnvNames, HeaderNames: m.HeaderNames,
		AllowedTools: m.AllowedTools, AllowedResources: m.AllowedResources,
	}.Build()
}

func agentOf(it *report.InventoryItem) *controltowerv1pb.VetInventoryEvent_AgentDetail {
	b := controltowerv1pb.VetInventoryEvent_AgentDetail_builder{Version: it.Version}
	if a := it.Agent; a != nil {
		b.PermissionMode, b.Model, b.InstructionFiles, b.ApiKeyEnvName = a.PermissionMode, a.Model, a.InstructionFiles, a.APIKeyEnvName
	}
	return b.Build()
}

func extensionOf(it *report.InventoryItem) *controltowerv1pb.VetInventoryEvent_IDEExtensionDetail {
	e := it.Extension
	if e == nil {
		return controltowerv1pb.VetInventoryEvent_IDEExtensionDetail_builder{}.Build()
	}
	return controltowerv1pb.VetInventoryEvent_IDEExtensionDetail_builder{
		Ide: e.IDE, PackageVersion: packageOf(e, it.Version),
	}.Build()
}

// packageOf returns the registry package of an extension, or nil when no
// marketplace serves it or vet does not send the names of its ecosystem. It gates only the package version of the event: itemOf sends the
// name and the identity of each item.
func packageOf(e *report.InventoryExtension, version string) *packagev1.PackageVersion {
	if e.Package == "" || version == "" {
		return nil
	}
	id, err := model.NewPackageVersion(e.Ecosystem, e.Package, version)
	if err != nil {
		log.Debugf("inventory sync: extension %s: %v", e.Package, err)
		return nil
	}
	pv, err := egress.Wire(id)
	if err != nil {
		log.Debugf("inventory sync: extension %s: %v", e.Package, err)
		return nil
	}
	return pv
}

func invocationContext(u *report.InventoryUser) *controltowerv1pb.EndpointInvocationContext {
	return controltowerv1pb.EndpointInvocationContext_builder{Username: u.Name, UsernameUid: u.UID}.Build()
}
