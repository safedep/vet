package runner

import (
	"github.com/safedep/vet/v2/internal/config"
	"github.com/safedep/vet/v2/internal/credentials"
	"github.com/safedep/vet/v2/internal/plugins/builtin"
	"github.com/safedep/vet/v2/internal/plugins/enrichers"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/insights"
	"github.com/safedep/vet/v2/internal/plugins/enrichers/malysis"
)

// Cloud is the link of one run to SafeDep Cloud. Each call of the run to
// SafeDep Cloud reads it, so that no call uses another host or another
// credential.
type Cloud struct {
	// Link is the SafeDep cloud config of the machine: the cloud gate and
	// the target.
	Link credentials.Link
	// Creds are the credentials of the run. The workload identity exchange
	// goes to the address of the link.
	Creds *credentials.Result
	// APIURL is the SafeDep API of the package lookups and the inventory
	// sync, from Link.APIURL.
	APIURL string
}

// OpenCloud resolves the credentials of the run and the SafeDep API with
// the link of the machine. On a managed endpoint the API is the address of
// the shared managed file, and cloud.endpoints.api does not apply.
func OpenCloud(cfg *config.Config, link credentials.Link) (*Cloud, error) {
	creds, err := link.Resolve(credentials.FromConfig(cfg.Cloud.Profile, cfg.Cloud.InsecureKeychainFallback, cfg.Cloud.KeychainFile))
	if err != nil {
		return nil, err
	}
	api, err := link.APIURL(cfg.Cloud.Endpoints.API)
	if err != nil {
		return nil, err
	}
	return &Cloud{Link: link, Creds: creds, APIURL: api}, nil
}

// Enrichers returns the options of the SafeDep enrichers of the run. The
// caller sets the options of the scan, such as the workers and the TTL.
func (c *Cloud) Enrichers(cfg *config.Config) enrichers.Options {
	return enrichers.Options{
		APIURL: c.APIURL, CommunityURL: cfg.Cloud.Endpoints.Community, Credentials: c.Creds,
		NoInsights: !builtin.Enabled(cfg, insights.Name), NoMalysis: !builtin.Enabled(cfg, malysis.Name),
	}
}
