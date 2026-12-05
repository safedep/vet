package rules

import (
	"fmt"
	"strings"
)

// The markers of the generated block of docs/crypto-rules.md.
const (
	DocStart = "<!-- crypto-rules:table:start -->"
	DocEnd   = "<!-- crypto-rules:table:end -->"
)

// Table returns the markdown of the profiles and the rows.
func Table() string {
	tab := mustTable()
	var b strings.Builder
	fmt.Fprintf(&b, "Rules version: %d\n\n", Version)
	b.WriteString("| Profile | Title | Base | Rules |\n| --- | --- | --- | --- |\n")
	for _, p := range tab.profiles {
		ids := make([]string, 0, len(p.rows))
		for _, i := range p.rows {
			ids = append(ids, "`"+tab.rows[i].ID+"`")
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", p.name, p.title, code(p.base), strings.Join(ids, ", "))
	}
	for _, name := range tab.reserved {
		fmt.Fprintf(&b, "| `%s` | Reserved. This version of vet does not ship it. | | |\n", name)
	}
	b.WriteString("\n| Rule | Match | Status | Deprecated after | Disallowed after | Source |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, r := range tab.rows {
		source := fmt.Sprintf("[source](%s)", r.Source)
		if r.Page > 0 {
			source = fmt.Sprintf("[source](%s), page %d", r.Source, r.Page)
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n", r.ID, r.Match.describe(), r.Status, year(r.DeprecatedAfter), year(r.DisallowedAfter), source)
	}
	return b.String()
}

func code(s string) string {
	if s == "" {
		return ""
	}
	return "`" + s + "`"
}

func year(y int) string {
	if y == 0 {
		return ""
	}
	return fmt.Sprint(y)
}

// describe writes the conditions of a match for a person.
func (m match) describe() string {
	var parts []string
	add := func(key string, list []string) {
		if len(list) > 0 {
			parts = append(parts, fmt.Sprintf("%s in (%s)", key, strings.Join(list, ", ")))
		}
	}
	add("algorithm", m.Algorithm)
	add("hash", m.Hash)
	add("mode", m.Mode)
	add("padding", m.Padding)
	add("operation", m.Operation)
	if p := m.Parameter; p != nil {
		switch {
		case p.Below > 0:
			parts = append(parts, fmt.Sprintf("parameter below %d bits", p.Below))
		case p.AtLeast > 0:
			parts = append(parts, fmt.Sprintf("parameter of %d bits or more", p.AtLeast))
		case len(p.In) > 0:
			add("parameter", p.In)
		default:
			parts = append(parts, fmt.Sprintf("parameter not in (%s)", strings.Join(p.NotIn, ", ")))
		}
	}
	if m.Root {
		parts = append(parts, "root or CA key")
	}
	return strings.Join(parts, " and ")
}
