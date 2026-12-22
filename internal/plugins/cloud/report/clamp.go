package report

import (
	"unicode/utf8"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// clamp cuts each string of m to the max_bytes rule of its field, and each
// list to the max_items rule of its field. The contract bounds each field,
// and a reader refuses a whole report for one value over a bound. A long
// value, such as the snippet of a finding, must not stop the report, so
// vet sends the first part of it. A list keeps its first items, and the
// mapper sets the count field of a list that has one. A map key keeps its
// value, because a cut key can name another entry.
func clamp(m protoreflect.Message) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		rules, _ := proto.GetExtension(fd.Options(), validate.E_Field).(*validate.FieldRules)
		switch {
		case fd.IsList():
			l := m.Mutable(fd).List()
			if limit := rules.GetRepeated().GetMaxItems(); rules.GetRepeated().HasMaxItems() && uint64(l.Len()) > limit {
				l.Truncate(int(limit))
			}
			items := rules.GetRepeated().GetItems().GetString()
			for i := range l.Len() {
				switch fd.Kind() {
				case protoreflect.MessageKind, protoreflect.GroupKind:
					clamp(l.Get(i).Message())
				case protoreflect.StringKind:
					l.Set(i, protoreflect.ValueOfString(cut(l.Get(i).String(), items.GetMaxBytes(), items.HasMaxBytes())))
				}
			}
		case fd.IsMap():
			values := rules.GetMap().GetValues().GetString()
			mp := m.Mutable(fd).Map()
			mp.Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				switch fd.MapValue().Kind() {
				case protoreflect.MessageKind, protoreflect.GroupKind:
					clamp(mv.Message())
				case protoreflect.StringKind:
					mp.Set(k, protoreflect.ValueOfString(cut(mv.String(), values.GetMaxBytes(), values.HasMaxBytes())))
				}
				return true
			})
		case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
			clamp(m.Mutable(fd).Message())
		case fd.Kind() == protoreflect.StringKind:
			if s := rules.GetString(); s.HasMaxBytes() {
				m.Set(fd, protoreflect.ValueOfString(cut(v.String(), s.GetMaxBytes(), true)))
			}
		}
		return true
	})
}

// cut returns the first max bytes of s that end at a whole UTF-8 character.
func cut(s string, max uint64, bounded bool) string {
	if !bounded || uint64(len(s)) <= max {
		return s
	}
	n := int(max)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
