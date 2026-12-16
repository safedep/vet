package credentials

import (
	"errors"
	"fmt"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/cloudtarget"
	"github.com/safedep/dry/cloud/managed"
)

// toolName names vet in the cloud config, as in tools.vet.cloud.
const toolName = "vet"

// Link is the SafeDep cloud config of the machine for one run: the shared
// managed file or the user cloud file, as dry reads it. The cloud gate, the
// workload identity exchange and the target of the run read one snapshot,
// so that they see the same files.
type Link struct {
	snap    managed.Snapshot
	addr    string
	addrErr error
}

// LoadLink reads the cloud config of the machine.
func LoadLink() Link { return NewLink(managed.Load()) }

// NewLink returns the link of a snapshot of the cloud config.
func NewLink(snap managed.Snapshot) Link {
	addr, _, err := cloudtarget.DataPlaneAddr(snap)
	return Link{snap: snap, addr: addr, addrErr: err}
}

// ExchangeAddr returns the SafeDep API address for the workload identity
// exchange. dry puts the exchange on the host of the data plane, so that the
// identity token of the job never goes to a host that the user sets on a
// managed endpoint. It is empty when the cloud config gives no valid address.
func (l Link) ExchangeAddr() string {
	if l.addrErr != nil {
		return ""
	}
	return l.addr
}

// Gate returns the cloud gate of vet for a use case of the cloud config,
// such as toolcontract.UseCaseInventory. An empty useCase checks vet only.
func (l Link) Gate(useCase string) Gate {
	return Gate{Gate: l.snap.Gate(toolName, useCase), useCase: useCase, err: l.snap.Err}
}

// Target returns the tenant and the SafeDep API address that the cloud
// config gives the login of the run. The file wins over the login. A file
// that names another tenant than the login gives a
// *cloudtarget.TenantMismatchError, and vet then sends nothing of the use case
// with that login. An anonymous run has no target.
func (l Link) Target(r *Result) (cloudtarget.Target, error) {
	if l.addrErr != nil {
		return cloudtarget.Target{}, l.addrErr
	}
	return cloudtarget.Resolve(l.snap, r.Credentials)
}

// Gate is the cloud gate of vet for one use case: on, off, or no config.
// With no config, vet applies its own config.
type Gate struct {
	managed.Gate
	useCase string
	err     error
}

// Off reports whether the cloud config turns vet or the use case off.
func (g Gate) Off() bool { return g.State == managed.GateOff }

// Invalid reports whether the gate is off because the cloud config is not
// valid.
func (g Gate) Invalid() bool { return g.Off() && g.err != nil }

// Reason names the file and the key that turned the gate off. It is empty
// when the gate is not off.
func (g Gate) Reason() string {
	switch {
	case !g.Off():
		return ""
	case g.Key != "":
		return fmt.Sprintf("%s sets %s: false", g.Source, g.Key)
	case g.ByDefault:
		return fmt.Sprintf("%s does not set use_cases.%s.enabled, and the use case is off by default", g.Source, g.useCase)
	case g.err != nil:
		return fmt.Sprintf("the SafeDep cloud config is not valid (%v)", g.err)
	}
	return g.Source + " turns vet off"
}

// TenantMismatch names the file, its tenant and the tenant of the login when
// err is a *cloudtarget.TenantMismatchError.
func TenantMismatch(err error) (string, bool) {
	var m *cloudtarget.TenantMismatchError
	if !errors.As(err, &m) {
		return "", false
	}
	login := "the login"
	if m.LoginSource != cloud.CredentialSourceUnspecified {
		login += " from the " + m.LoginSource.String()
	}
	return fmt.Sprintf("%s sets the tenant %s, and %s is for the tenant %s", m.File, m.FileTenant, login, m.LoginTenant), true
}
