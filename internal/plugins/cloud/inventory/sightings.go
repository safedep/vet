package inventory

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/fnv"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	controltowerv1pb "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/dry/log"
	"google.golang.org/protobuf/proto"

	"github.com/safedep/vet/v2/internal/plugins/internal/egress"
	"github.com/safedep/vet/v2/internal/plugins/sources/endpoint"
	"github.com/safedep/vet/v2/internal/state"
	"github.com/safedep/vet/v2/model"
	"github.com/safedep/vet/v2/plugin"
)

type (
	location = controltowerv1pb.VetInventoryEvent_PackageDetail_Location
	reason   = controltowerv1pb.VetInventoryEvent_PackageDetail_Reason
)

const (
	reasonNew      = controltowerv1pb.VetInventoryEvent_PackageDetail_REASON_NEW
	reasonChanged  = controltowerv1pb.VetInventoryEvent_PackageDetail_REASON_CHANGED
	reasonBaseline = controltowerv1pb.VetInventoryEvent_PackageDetail_REASON_BASELINE
)

// The baseline of a version goes between day baselineFirstDay and day
// baselineFirstDay+baselineDays-1 after its last send. A hash of the
// endpoint and the version picks the day, so the baselines of one endpoint
// spread over the days.
const (
	baselineFirstDay = 23
	baselineDays     = 8
)

// sentKeep is how long the sent set keeps a version that no audit sends.
// SafeDep Cloud counts a version as held for 35 days after its last
// sighting.
const sentKeep = 35 * 24 * time.Hour

// maxVersionChars is the longest version that SafeDep Cloud records. It
// refuses a longer one.
const maxVersionChars = 100

// version is a package version that the audit found, with its locations.
type version struct {
	id        state.SentVersion
	wire      *packagev1.PackageVersion
	locations []*location
}

// sighting is a version that the audit sends, and why.
type sighting struct {
	version
	reason reason
	digest string
}

// versions returns each package version of the audit that SafeDep Cloud
// records as a sighting, in the order of its wire identity, and the number
// of versions that SafeDep Cloud refuses. A local use gives no location.
// A version with no location gives none: a version that each manifest
// builds from its own tree is not a registry package, an extension stays
// an inventory item, and a workflow has no location kind.
func versions(a Audit) ([]version, int) {
	manifests := make(map[string]*model.Manifest, len(a.Manifests))
	for _, m := range a.Manifests {
		manifests[m.ID] = m
	}
	homes := sortedHomes(a.Homes)
	byID := map[state.SentVersion]*version{}
	refused := 0
	for _, p := range a.Packages {
		if p.ID.RawVersion() == "" {
			continue
		}
		if !recordable(p.ID) {
			log.Debugf("inventory sync: SafeDep Cloud does not record the name or the version of %q", p.ID.PURL())
			refused++
			continue
		}
		wire, err := egress.Wire(p.ID)
		if err != nil {
			log.Debugf("inventory sync: %s: %v", p.ID.PURL(), err)
			continue
		}
		var locs []*location
		for _, u := range p.Uses {
			m, ok := manifests[u.ManifestID]
			if !ok || u.Local {
				continue
			}
			if l := locationOf(m, &model.Package{Direct: u.Direct, Dev: u.Dev}, a.Root, homes); l != nil {
				locs = append(locs, l)
			}
		}
		if len(locs) == 0 {
			continue
		}
		key := state.SentVersion{
			Ecosystem: wire.GetPackage().GetEcosystem().String(), Name: wire.GetPackage().GetName(), Version: wire.GetVersion(),
		}
		if v, ok := byID[key]; ok {
			v.locations = append(v.locations, locs...)
			continue
		}
		byID[key] = &version{id: key, wire: wire, locations: locs}
	}
	out := make([]version, 0, len(byID))
	for _, v := range byID {
		v.locations = sortLocations(v.locations)
		out = append(out, *v)
	}
	slices.SortFunc(out, func(x, y version) int { return compareIDs(x.id, y.id) })
	return out, refused
}

// recordable reports a name and a version that SafeDep Cloud records: a
// version of at most maxVersionChars, and no control character, such as
// a NUL that a lockfile of a cloned repository can hold. The store of
// SafeDep Cloud refuses a NUL, and it would refuse the whole batch.
func recordable(id model.PackageVersion) bool {
	return utf8.RuneCountInString(id.RawVersion()) <= maxVersionChars &&
		!strings.ContainsFunc(id.RawName(), unicode.IsControl) && !strings.ContainsFunc(id.RawVersion(), unicode.IsControl)
}

func compareIDs(x, y state.SentVersion) int {
	return cmp.Or(cmp.Compare(x.Ecosystem, y.Ecosystem), cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version))
}

// locationOf maps the manifest of a package to its location, or nil for a
// manifest that holds no package that SafeDep Cloud records. A package on
// disk does not tell whether a project needs it directly or to develop,
// so only a declared package has a relation and a dependency group.
func locationOf(m *model.Manifest, p *model.Package, root string, homes []plugin.Home) *location {
	path := filepath.Clean(filepath.FromSlash(m.Path))
	if !filepath.IsAbs(path) && root != "" {
		path = filepath.Join(root, path)
	}
	b := controltowerv1pb.VetInventoryEvent_PackageDetail_Location_builder{
		ManifestPath: path, Extractor: m.Extractor,
		Scope: controltowerv1pb.InventoryScope_INVENTORY_SCOPE_PROJECT,
		User:  userOf(path, homes),
	}
	switch m.Kind {
	case model.ManifestKindEndpoint:
		if m.Extractor == endpoint.ExtensionsExtractor {
			return nil
		}
		b.Scope = controltowerv1pb.InventoryScope_INVENTORY_SCOPE_SYSTEM
		b.ManifestKind = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_GLOBAL_FOLDER
		if b.User != "" {
			b.ManifestKind = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_HOME_FOLDER
		}
	case model.ManifestKindInstalled:
		b.ManifestKind = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_INSTALLED
	case model.ManifestKindLockfile, model.ManifestKindManifest, model.ManifestKindSBOM:
		b.ManifestKind = declaredKinds[m.Kind]
		b.Relation = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_RELATION_TRANSITIVE
		if p.Direct {
			b.Relation = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_RELATION_DIRECT
		}
		b.DependencyGroup = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_DEPENDENCY_GROUP_PRODUCTION
		if p.Dev {
			b.DependencyGroup = controltowerv1pb.VetInventoryEvent_PackageDetail_Location_DEPENDENCY_GROUP_DEVELOPMENT
		}
	default:
		return nil
	}
	return b.Build()
}

var declaredKinds = map[model.ManifestKind]controltowerv1pb.VetInventoryEvent_PackageDetail_Location_ManifestKind{
	model.ManifestKindLockfile: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_LOCKFILE,
	model.ManifestKindManifest: controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_MANIFEST,
	model.ManifestKindSBOM:     controltowerv1pb.VetInventoryEvent_PackageDetail_Location_MANIFEST_KIND_SBOM,
}

// sortedHomes returns the homes with the longest path first, so that
// userOf finds the deepest home.
func sortedHomes(homes []plugin.Home) []plugin.Home {
	out := slices.Clone(homes)
	slices.SortFunc(out, func(x, y plugin.Home) int { return cmp.Compare(len(y.Path), len(x.Path)) })
	return out
}

// userOf returns the user of the deepest home that holds path, or "".
// homes is in the order of the longest path first.
func userOf(path string, homes []plugin.Home) string {
	for _, h := range homes {
		if h.User == nil || h.Path == "" {
			continue
		}
		if path == h.Path || strings.HasPrefix(path, strings.TrimSuffix(h.Path, string(filepath.Separator))+string(filepath.Separator)) {
			return h.User.Name
		}
	}
	return ""
}

// sortLocations drops the copies and sorts the locations by path,
// extractor and kind.
func sortLocations(locs []*location) []*location {
	slices.SortFunc(locs, func(x, y *location) int {
		return cmp.Or(cmp.Compare(x.GetManifestPath(), y.GetManifestPath()), cmp.Compare(x.GetExtractor(), y.GetExtractor()),
			cmp.Compare(x.GetManifestKind(), y.GetManifestKind()), cmp.Compare(x.GetUser(), y.GetUser()),
			cmp.Compare(x.GetRelation(), y.GetRelation()), cmp.Compare(x.GetDependencyGroup(), y.GetDependencyGroup()))
	})
	return slices.CompactFunc(locs, func(x, y *location) bool { return proto.Equal(x, y) })
}

// digest returns the SHA-256 of the sorted locations. It hashes the
// fields in a fixed order, each with its length, and not the proto bytes:
// a new release of protobuf or of the contract must not change the digest
// and send each version of each endpoint again.
func digest(locs []*location) string {
	h := sha256.New()
	field := func(s string) {
		// hash.Hash.Write never returns an error.
		_, _ = h.Write(binary.AppendUvarint(nil, uint64(len(s))))
		_, _ = h.Write([]byte(s))
	}
	for _, l := range locs {
		field(l.GetManifestPath())
		field(l.GetManifestKind().String())
		field(l.GetExtractor())
		field(l.GetScope().String())
		field(l.GetUser())
		field(l.GetRelation().String())
		field(l.GetDependencyGroup().String())
	}
	return hex.EncodeToString(h.Sum(nil))
}

// plan returns the sightings of the audit: new for a version that the
// sent set does not hold, changed for a version whose locations changed,
// and baseline for a version on or after its baseline day. A version that
// the audit does not find gives no sighting.
func plan(found []version, sent map[state.SentVersion]state.Sent, endpoint string, now time.Time) []sighting {
	var out []sighting
	for _, v := range found {
		d := digest(v.locations)
		last, ok := sent[v.id]
		switch {
		case !ok:
			out = append(out, sighting{version: v, reason: reasonNew, digest: d})
		case last.Digest != d:
			out = append(out, sighting{version: v, reason: reasonChanged, digest: d})
		case !now.Before(last.SentAt.Add(time.Duration(baselineDay(endpoint, v.id)) * 24 * time.Hour)):
			out = append(out, sighting{version: v, reason: reasonBaseline, digest: d})
		}
	}
	return out
}

// baselineDay returns the day after its last send that a version gets its
// baseline, from baselineFirstDay to baselineFirstDay+baselineDays-1.
func baselineDay(endpoint string, id state.SentVersion) int {
	h := fnv.New64a()
	for _, s := range []string{endpoint, id.Ecosystem, id.Name, id.Version} {
		_, _ = h.Write([]byte(s + "\x00"))
	}
	return baselineFirstDay + int(h.Sum64()%baselineDays)
}

// auditScope returns the OS account that runs the audit. On Unix vet looks
// up the uid of the process, so a USER variable that names another account
// does not change the scope. An account that the lookup does not find gives
// uid:<n>.
func auditScope() string {
	uid := os.Getuid()
	lookup := func() (*user.User, error) { return user.LookupId(strconv.Itoa(uid)) }
	if runtime.GOOS == "windows" {
		lookup = user.Current
	}
	return accountOf(lookup, uid)
}

func accountOf(lookup func() (*user.User, error), uid int) string {
	if u, err := lookup(); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid:" + strconv.Itoa(uid)
}
