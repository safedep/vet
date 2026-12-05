//go:build cgo

package codeusage

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sync"

	callgraphv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/code/callgraph/v1"
	"github.com/safedep/code/plugin/callgraph"
	"google.golang.org/protobuf/encoding/protojson"
	"gopkg.in/yaml.v3"
)

// signatureFiles are the code signatures, one YAML file for each product,
// under <vendor>/<category>/.
//
//go:embed signatures
var signatureFiles embed.FS

// signatureFile is the layout of a signature file.
type signatureFile struct {
	Version    string           `yaml:"version"`
	Signatures []map[string]any `yaml:"signatures"`
}

// signatureSet holds the call graph signatures and their crypto blocks.
type signatureSet struct {
	signatures []*callgraphv1.Signature
	blocks     cryptoBlocks
}

// loadSignatures reads and checks the embedded signatures once.
var loadSignatures = sync.OnceValues(func() (*signatureSet, error) {
	return readSignatures(signatureFiles)
})

// signatureBlocks returns the crypto blocks of the embedded signatures.
func signatureBlocks() (cryptoBlocks, error) {
	set, err := loadSignatures()
	if err != nil {
		return nil, err
	}
	return set.blocks, nil
}

// signaturesHash is the SHA-256 of the signature files, in walk order. The
// cached analysis of a file holds its matches, so a new signature must miss
// every stored artifact.
var signaturesHash = sync.OnceValues(func() (string, error) {
	h := sha256.New()
	err := fs.WalkDir(signatureFiles, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(signatureFiles, p)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(h, "%s\x00%d\x00%s", p, len(data), data)
		return err
	})
	return hex.EncodeToString(h.Sum(nil))[:16], err
})

// readSignatures reads every signature file of fsys. The YAML keys are the
// JSON names of the protobuf message, so protojson decodes each signature
// after readSignatures takes out its crypto blocks.
func readSignatures(fsys fs.FS) (*signatureSet, error) {
	var out []*callgraphv1.Signature
	blocks := cryptoBlocks{}
	seen := map[string]string{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (path.Ext(p) != ".yaml" && path.Ext(p) != ".yml") {
			return err
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		var file signatureFile
		if err := yaml.Unmarshal(data, &file); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for _, raw := range file.Signatures {
			if err := takeCryptoBlocks(raw, blocks); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			b, err := json.Marshal(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			var sig callgraphv1.Signature
			if err := protojson.Unmarshal(b, &sig); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			if other, dup := seen[sig.GetId()]; dup {
				return fmt.Errorf("%s: signature %s is also in %s", p, sig.GetId(), other)
			}
			seen[sig.GetId()] = p
			out = append(out, &sig)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := callgraph.ValidateSignatures(out); err != nil {
		return nil, fmt.Errorf("invalid signature: %w", err)
	}
	return &signatureSet{signatures: out, blocks: blocks}, nil
}

func signatureOf(s *callgraphv1.Signature) Signature {
	return Signature{
		ID: s.GetId(), Description: s.GetDescription(), Vendor: s.GetVendor(), Product: s.GetProduct(),
		Service: s.GetService(), Tags: s.GetTags(),
	}
}
