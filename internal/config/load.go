package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Layer names where a value came from.
type Layer string

const (
	LayerDefault Layer = "default"
	// LayerPreset is the preset of vet scan --preset. It sits above the
	// defaults and below each other layer.
	LayerPreset  Layer = "preset"
	LayerManaged Layer = "managed"
	LayerFile    Layer = "file"
	LayerEnv     Layer = "env"
	LayerFlag    Layer = "flag"
)

// Origin is the layer and the file or variable behind one key.
type Origin struct {
	Layer  Layer  `json:"layer"`
	Source string `json:"source,omitempty"`
}

// Short returns the layer and the source, with the base name of a file,
// as "file config.yml", so a report shows no local path. It is "" for the
// default layer.
func (o Origin) Short() string {
	switch o.Layer {
	case LayerDefault:
		return ""
	case LayerFile, LayerManaged:
		return string(o.Layer) + " " + filepath.Base(o.Source)
	}
	return o.String()
}

// String returns the layer and the source, as "file /etc/vet.yml".
func (o Origin) String() string {
	if o.Source == "" {
		return string(o.Layer)
	}
	return string(o.Layer) + " " + o.Source
}

// Origins records the origin of each key, for "vet config show --origin".
type Origins struct {
	byKey map[string]Origin
}

// Of returns the origin of a key. A key with no record is a default.
func (o *Origins) Of(key string) Origin {
	if v, ok := o.byKey[key]; ok {
		return v
	}
	return Origin{Layer: LayerDefault}
}

// Keys returns the keys that a layer above the defaults set, sorted.
func (o *Origins) Keys() []string {
	out := make([]string, 0, len(o.byKey))
	for k := range o.byKey {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (o *Origins) set(key string, origin Origin) { o.byKey[key] = origin }

// LoadOptions are the inputs of Load. The caller resolves the file paths.
type LoadOptions struct {
	// ManagedFile is the administrator's file. It applies only when it
	// exists and TrustManaged accepts it.
	ManagedFile string
	// ConfigFile is the file of --config. It must exist when it is set.
	ConfigFile string
	// ConfigData, when not nil, is the content of ConfigFile. Load reads
	// it in place of the file on disk and skips the managed file, so that
	// vet config set checks a change before it writes the file.
	ConfigData []byte
	// UserFile is the user's config.yml. It is optional.
	UserFile string
	// Flags maps a key to the raw value of the flag that sets it.
	Flags map[string]string
	// LookupEnv reads a variable. It defaults to os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// Environ lists the variables, for the VET_PLUGINS_* keys. With no
	// Environ, vet reads no plugin variable.
	Environ func() []string
	// Plugins are the built-in plugins. A key of the plugins section must
	// name one of them. A variable turns "-" into "_", so vet also needs the
	// names to map a VET_PLUGINS_* variable back to its key.
	Plugins []Plugin
	// TrustManaged checks the owner of the managed file and its directories.
	// It defaults to ManagedFileTrusted.
	TrustManaged func(path string) bool
	// Preset is the preset of vet scan --preset, or "".
	Preset string
}

// Loaded is the effective config and how vet built it.
type Loaded struct {
	Config   *Config
	Origins  *Origins
	Warnings []string
	// File is the config file that applied, or "".
	File string
	// FileLayer is LayerManaged, LayerFile or "" when no file applied.
	FileLayer Layer
	// Locked holds the keys that the managed file locks.
	Locked map[string]bool
	// UnknownKeys holds the unknown keys of the file. "vet config validate"
	// reports them as errors.
	UnknownKeys []string

	plugins pluginSet
}

// Load builds the effective config from the defaults, one config file, the
// VET_* variables and the flags, from the lowest layer to the highest.
func Load(opts LoadOptions) (*Loaded, error) {
	if opts.LookupEnv == nil {
		opts.LookupEnv = os.LookupEnv
	}
	if opts.TrustManaged == nil {
		opts.TrustManaged = ManagedFileTrusted
	}

	tree, err := toTree(Default())
	if err != nil {
		return nil, err
	}

	l := &Loaded{Origins: &Origins{byKey: map[string]Origin{}}, Locked: map[string]bool{}, plugins: newPluginSet(opts.Plugins)}
	if opts.Preset != "" {
		if err := l.applyPreset(tree, opts.Preset); err != nil {
			return nil, err
		}
	}

	path, layer, err := pickFile(opts)
	if err != nil {
		return nil, err
	}
	if path != "" {
		fileTree, err := readTree(path, opts.ConfigData)
		if err != nil {
			return nil, err
		}
		l.File, l.FileLayer = path, layer
		if layer == LayerManaged && opts.ConfigFile != "" {
			l.Warnings = append(l.Warnings, fmt.Sprintf("--config %s is ignored: the managed file %s applies", opts.ConfigFile, path))
		}
		for _, key := range leaves(fileTree, "") {
			if !l.plugins.knownKey(key) && !isSectionKey(key) {
				msg := fmt.Sprintf("%s: unknown key %s", path, key)
				if a := l.plugins.advice(key); a != "" {
					msg += ". " + a
				}
				l.Warnings = append(l.Warnings, msg)
				l.UnknownKeys = append(l.UnknownKeys, key)
				// vet does not read the key, so the effective config does not
				// hold it. Else vet config show would list it as a default.
				dropKey(fileTree, key)
				continue
			}
			origin := Origin{Layer: layer, Source: path}
			if err := checkKind(key, valueAt(fileTree, key)); err != nil {
				return nil, invalidValue(key, fmt.Sprint(valueAt(fileTree, key)), origin, err)
			}
			l.Origins.set(key, origin)
		}
		merge(tree, fileTree)

		if layer == LayerManaged && lockdown(fileTree) {
			for _, key := range leaves(fileTree, "") {
				l.Locked[key] = true
			}
		}
	}

	for _, key := range Keys() {
		name := EnvName(key)
		raw, ok := opts.LookupEnv(name)
		if !ok {
			continue
		}
		if l.Locked[key] {
			l.Warnings = append(l.Warnings, fmt.Sprintf("%s is ignored: the managed file %s locks %s", name, l.File, key))
			continue
		}
		if err := setKey(tree, key, raw); err != nil {
			return nil, invalidValue(key, raw, Origin{Layer: LayerEnv, Source: name}, err)
		}
		l.Origins.set(key, Origin{Layer: LayerEnv, Source: name})
	}

	if opts.Environ != nil {
		vars := opts.Environ()
		sort.Strings(vars)
		for _, kv := range vars {
			name, raw, _ := strings.Cut(kv, "=")
			if !strings.HasPrefix(name, "VET_PLUGINS_") {
				continue
			}
			key, ok := pluginEnvKey(name, l.plugins.names())
			if !ok || !l.plugins.known(key) {
				l.Warnings = append(l.Warnings, fmt.Sprintf("%s names no plugin key, so vet ignores it. %s", name, l.plugins.envAdvice(name)))
				continue
			}
			if l.Locked[key] {
				l.Warnings = append(l.Warnings, fmt.Sprintf("%s is ignored: the managed file %s locks %s", name, l.File, key))
				continue
			}
			if err := setKey(tree, key, raw); err != nil {
				return nil, invalidValue(key, raw, Origin{Layer: LayerEnv, Source: name}, err)
			}
			l.Origins.set(key, Origin{Layer: LayerEnv, Source: name})
		}
	}

	flagKeys := make([]string, 0, len(opts.Flags))
	for k := range opts.Flags {
		flagKeys = append(flagKeys, k)
	}
	sort.Strings(flagKeys)
	for _, key := range flagKeys {
		raw := opts.Flags[key]
		if !l.plugins.knownKey(key) {
			return nil, l.plugins.unknownKey(key)
		}
		if l.Locked[key] {
			return nil, lockedKey(key, l.File)
		}
		if err := setKey(tree, key, raw); err != nil {
			return nil, invalidValue(key, raw, Origin{Layer: LayerFlag}, err)
		}
		l.Origins.set(key, Origin{Layer: LayerFlag})
	}

	cfg, err := fromTree(tree)
	if err != nil {
		return nil, newError(CodeInvalid, fmt.Sprintf("invalid config: %v", err), "Run vet config validate to see the key.")
	}
	l.Config = cfg
	return l, nil
}

func pickFile(opts LoadOptions) (string, Layer, error) {
	if opts.ConfigData != nil {
		return opts.ConfigFile, LayerFile, nil
	}
	if opts.ManagedFile != "" && fileExists(opts.ManagedFile) && opts.TrustManaged(opts.ManagedFile) {
		return opts.ManagedFile, LayerManaged, nil
	}
	if opts.ConfigFile != "" {
		if !fileExists(opts.ConfigFile) {
			return "", "", newError(CodeFileMissing,
				fmt.Sprintf("config file %s does not exist", opts.ConfigFile),
				"Check the path of --config.")
		}
		return opts.ConfigFile, LayerFile, nil
	}
	if opts.UserFile != "" && fileExists(opts.UserFile) {
		return opts.UserFile, LayerFile, nil
	}
	return "", "", nil
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// readTree reads the tree of a config file, or of data when it is not nil.
func readTree(path string, data []byte) (map[string]any, error) {
	b := data
	if b == nil {
		var err error
		if b, err = os.ReadFile(path); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return map[string]any{}, nil
			}
			return nil, newError(CodeFileUnreadable, fmt.Sprintf("read config file %s: %v", path, err), "Check the file mode.")
		}
	}
	tree := map[string]any{}
	if len(bytes.TrimSpace(b)) == 0 {
		return tree, nil
	}
	if err := yaml.Unmarshal(b, &tree); err != nil {
		return nil, newError(CodeFileInvalid, fmt.Sprintf("parse config file %s: %v", path, err), "Fix the YAML syntax.")
	}
	return tree, nil
}

func lockdown(tree map[string]any) bool {
	m, ok := tree["managed"].(map[string]any)
	if !ok {
		return false
	}
	v, ok := m["lockdown"].(bool)
	return ok && v
}

// isSectionKey accepts a key that is a whole section set to an empty value,
// for example "plugins: {}".
func isSectionKey(key string) bool {
	prefix := key + "."
	for k := range knownKeys {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return key == "plugins"
}

func toTree(c Config) (map[string]any, error) {
	b, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	tree := map[string]any{}
	if err := yaml.Unmarshal(b, &tree); err != nil {
		return nil, err
	}
	return tree, nil
}

func fromTree(tree map[string]any) (*Config, error) {
	b, err := yaml.Marshal(tree)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if c.Plugins == nil {
		c.Plugins = map[string]PluginConfig{}
	}
	return &c, nil
}

// leaves returns the dotted keys of the scalar and list values of a tree.
func leaves(tree map[string]any, prefix string) []string {
	var out []string
	for k, v := range tree {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok && len(sub) > 0 {
			out = append(out, leaves(sub, key)...)
			continue
		}
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func merge(dst, src map[string]any) {
	for k, v := range src {
		if sub, ok := v.(map[string]any); ok {
			if d, ok := dst[k].(map[string]any); ok {
				merge(d, sub)
				continue
			}
		}
		dst[k] = v
	}
}

// dropKey removes a dotted key from a tree, and each section that it
// leaves empty.
func dropKey(tree map[string]any, key string) {
	head, rest, nested := strings.Cut(key, ".")
	if !nested {
		delete(tree, head)
		return
	}
	sub, ok := tree[head].(map[string]any)
	if !ok {
		return
	}
	dropKey(sub, rest)
	if len(sub) == 0 {
		delete(tree, head)
	}
}

// setKey parses a raw value for a key and sets it in the tree.
func setKey(tree map[string]any, key, raw string) error {
	v, err := parseValue(key, raw)
	if err != nil {
		return err
	}
	parts := strings.Split(key, ".")
	node := tree
	for _, p := range parts[:len(parts)-1] {
		next, ok := node[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			node[p] = next
		}
		node = next
	}
	node[parts[len(parts)-1]] = v
	return nil
}

// checkKind returns the error of a file value with the wrong type for its
// key, as a string for a number. The YAML decoder would name a line of the
// merged tree, not of the file.
func checkKind(key string, v any) error {
	switch knownKeys[key].Kind {
	case kindBool:
		if _, ok := v.(bool); !ok {
			return errNotBool
		}
	case kindInt:
		if _, ok := v.(int); !ok {
			return errNotInt
		}
	}
	return nil
}

// valueAt returns the value of a dotted key in a tree, or nil.
func valueAt(tree map[string]any, key string) any {
	var v any = tree
	for p := range strings.SplitSeq(key, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func parseValue(key, raw string) (any, error) {
	info, known := knownKeys[key]
	if !known {
		// A plugin key takes a YAML scalar, so "14" is a number and "true" a bool.
		var v any
		if err := yaml.Unmarshal([]byte(raw), &v); err != nil || v == nil {
			return raw, nil // A value that is not a YAML scalar stays a string.
		}
		return v, nil
	}
	switch info.Kind {
	case kindBool:
		b, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return nil, errNotBool
		}
		return b, nil
	case kindInt:
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return nil, errNotInt
		}
		return n, nil
	case kindList:
		var out []any
		for _, s := range strings.Split(raw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out, nil
	default:
		return raw, nil
	}
}

// RefuseLocked returns an error for the first key that the managed file
// locks. A command calls it with the keys of the flags that the user set,
// as --fail-on for policy.fail_on: a flag for a locked key is a usage
// error, as in the config design, section 3.2.
func (l *Loaded) RefuseLocked(keys ...string) error {
	for _, k := range keys {
		if l.Locked[k] {
			return lockedKey(k, l.File)
		}
	}
	return nil
}

// pluginEnvKey maps a VET_PLUGINS_* variable to its key, as
// VET_PLUGINS_DEPENDENCY_COOLDOWN_OPTIONS_DAYS to
// plugins.dependency-cooldown.options.days. The longest plugin name that
// fits wins, and an option name is in lower case.
func pluginEnvKey(name string, plugins []string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "VET_PLUGINS_")
	if !ok {
		return "", false
	}
	best := ""
	for _, p := range plugins {
		if strings.HasPrefix(rest, envPart(p)+"_") && len(p) > len(best) {
			best = p
		}
	}
	if best == "" {
		return "", false
	}
	field := strings.TrimPrefix(rest, envPart(best)+"_")
	switch {
	case field == "ENABLED":
		return "plugins." + best + ".enabled", true
	case strings.HasPrefix(field, "OPTIONS_") && len(field) > len("OPTIONS_"):
		return "plugins." + best + ".options." + strings.ToLower(strings.TrimPrefix(field, "OPTIONS_")), true
	}
	return "", false
}
