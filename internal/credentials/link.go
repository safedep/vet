package credentials

import (
	"errors"
	"fmt"
	"strings"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/cloud/cloudtarget"
	"github.com/safedep/dry/cloud/managed"
	"github.com/safedep/dry/usefulerror"
)

// toolName names vet in the cloud config, as in tools.vet.cloud.
const toolName = "vet"

// CodeEndpointURL is the error code of a cloud.endpoint_url in the shared
// managed file that dry cannot turn into an address. The command exits
// with code 2.
const CodeEndpointURL = "credentials_endpoint_url_invalid"

// HelpEndpointURL tells the user how to fix the cloud.endpoint_url of the
// shared managed file.
const HelpEndpointURL = "Ask the administrator of the machine to set cloud.endpoint_url in the shared managed file " +
	"to an https URL with a host, or to remove the key. Without the key, vet uses https://api.safedep.io"

// Link is the SafeDep cloud config of the machine for one run: the shared
// managed file or the user cloud file, as dry reads it. The cloud gate, the
// address of the SafeDep API and the target of the run read one snapshot,
// so that they see the same files.
//
// In managed mode every call of the run to SafeDep Cloud goes to the
// address that dry gives: the cloud.endpoint_url of the shared managed
// file, else api.safedep.io:443. That is the workload identity exchange
// (Resolve), and the package lookups and the inventory sync (APIURL). vet
// then ignores cloud.endpoints.api and the environment, so a run uses one
// host and one credential.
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

// Resolve resolves the credentials of the run. The workload identity
// exchange goes to the address that dry gives, so the identity token of a
// job never goes to a host that a user sets on a managed endpoint. A
// cloud.endpoint_url that dry cannot read stops the run.
func (l Link) Resolve(o Options) (*Result, error) {
	if l.addrErr != nil {
		return nil, l.endpointURLError()
	}
	o.exchangeAddr = l.addr
	return resolve(o)
}

// APIURL returns the URL of the SafeDep API for the cloud calls of the run.
// configured is cloud.endpoints.api. It applies only when no shared managed
// file links the machine.
func (l Link) APIURL(configured string) (string, error) {
	if l.snap.Mode != managed.LoadedManaged {
		return configured, nil
	}
	if l.addrErr != nil {
		return "", l.endpointURLError()
	}
	// The default port gives the URL of the default config, so that the
	// inventory sync keeps the log of an older vet.
	return "https://" + strings.TrimSuffix(l.addr, ":443"), nil
}

// endpointURLError names the file and the key. vet never falls back to an
// address that the user sets, because the run would send the credential of
// the managed tenant there.
func (l Link) endpointURLError() error {
	detail := strings.TrimPrefix(l.addrErr.Error(), "cloudtarget: ")
	msg := "vet cannot call SafeDep Cloud, because the shared managed file is not valid: " + detail
	return usefulerror.NewUsefulError().
		Wrap(l.addrErr).
		WithCode(CodeEndpointURL).
		WithHumanError(msg).
		WithHelp(HelpEndpointURL).
		WithMsg(msg)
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
		return cloudtarget.Target{}, l.endpointURLError()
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
