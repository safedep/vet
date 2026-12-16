package stub

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	controltowerv1grpc "buf.build/gen/go/safedep/api/grpc/go/safedep/services/controltower/v1/controltowerv1grpc"
	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"buf.build/go/protovalidate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

// EndpointSync counts the SyncEvents calls of the endpoint service.
const EndpointSync = "endpointsync"

type endpointService struct {
	controltowerv1grpc.UnimplementedEndpointServiceServer
	s *Server
}

// SyncEvents records the events of a batch and confirms each one. It
// refuses a batch that breaks the rules of the API contract, as SafeDep
// Cloud does. Under a workload credential it refuses an endpoint that is
// not the endpoint of the credential. With RefusePackages it reports each
// package sighting as a failed event.
func (e *endpointService) SyncEvents(ctx context.Context, req *controltowerv1.SyncEventsRequest) (*controltowerv1.SyncEventsResponse, error) {
	if err := e.s.begin(ctx, EndpointSync); err != nil {
		return nil, err
	}
	if v := validator(); v != nil {
		if err := v.Validate(req); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	workload, err := e.s.checkWorkload(ctx)
	if err != nil {
		return nil, err
	}
	if workload != "" {
		if err := checkWorkloadEndpoint(req.GetEndpoint()); err != nil {
			return nil, err
		}
	}
	md, _ := metadata.FromIncomingContext(ctx)
	tenant := first(md, "x-tenant-id")
	e.s.mu.Lock()
	defer e.s.mu.Unlock()
	ids := make([]string, 0, len(req.GetEvents()))
	var failed []*controltowerv1.EventError
	for _, ev := range req.GetEvents() {
		if e.s.refusePackages != controltowerv1.EventErrorCode_EVENT_ERROR_CODE_UNSPECIFIED &&
			ev.GetVetEvent().GetItemObserved().GetKind() == controltowerv1pb.InventoryItemKind_INVENTORY_ITEM_KIND_PACKAGE {
			failed = append(failed, controltowerv1.EventError_builder{
				EventId: ev.GetEventId(), ErrorCode: e.s.refusePackages, Message: "stub: refused",
			}.Build())
			continue
		}
		ids = append(ids, ev.GetEventId())
		b, err := stableJSON(ev)
		if err != nil {
			return nil, err
		}
		e.s.events = append(e.s.events, SyncedEvent{
			Tenant: tenant, Endpoint: req.GetEndpoint().GetIdentifier(), MachineID: req.GetEndpoint().GetMachineId(), JSON: string(b),
		})
	}
	return controltowerv1.SyncEventsResponse_builder{ConfirmedEventIds: ids, FailedEvents: failed}.Build(), nil
}

// RefusePackages makes SyncEvents report each package sighting as a failed
// event with the event error code of the name, such as INVALID_PAYLOAD.
// UNSPECIFIED stops it.
func (s *Server) RefusePackages(name string) error {
	code, ok := controltowerv1.EventErrorCode_value["EVENT_ERROR_CODE_"+strings.ToUpper(name)]
	if !ok {
		return fmt.Errorf("stub: unknown event error code %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refusePackages = controltowerv1.EventErrorCode(code)
	return nil
}

var validator = sync.OnceValue(func() protovalidate.Validator {
	v, err := protovalidate.New()
	if err != nil {
		return nil
	}
	return v
})

// SyncedEvent is one event that the stub received.
type SyncedEvent struct {
	Tenant    string
	Endpoint  string
	MachineID string
	// JSON is the event in compact protojson with the proto field names.
	JSON string
}

// Events returns the events that the stub received, in order.
func (s *Server) Events() []SyncedEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SyncedEvent(nil), s.events...)
}

// stableJSON returns the compact JSON of an event. protojson varies its
// white space on purpose, so the stub encodes the value again, and a
// script can match a fixed text.
func stableJSON(ev *controltowerv1.ToolEvent) ([]byte, error) {
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(ev)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}
