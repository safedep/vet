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
// value, because a cut key can name another entry. The clamp does not cut
// the number of pairs of a map. vet writes few pairs to each map.
//
// The clamp writes into the message. The header builder copies each slice
// and map of the vet report, so the other sinks read the whole values.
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
					l.Set(i, protoreflect.ValueOfString(cut(l.Get(i).String(), items)))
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
					mp.Set(k, protoreflect.ValueOfString(cut(mv.String(), values)))
				}
				return true
			})
		case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
			clamp(m.Mutable(fd).Message())
		case fd.Kind() == protoreflect.StringKind:
			m.Set(fd, protoreflect.ValueOfString(cut(v.String(), rules.GetString())))
		}
		return true
	})
}

// cut returns the first max_bytes of s that end at a whole UTF-8
// character, or s when r sets no max_bytes.
func cut(s string, r *validate.StringRules) string {
	if !r.HasMaxBytes() || uint64(len(s)) <= r.GetMaxBytes() {
		return s
	}
	n := int(r.GetMaxBytes())
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
