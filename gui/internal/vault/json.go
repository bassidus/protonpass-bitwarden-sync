package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// Object is a JSON object that remembers its key order. Exports are passed
// through with everything we don't touch left as it was, and the order of
// Proton Pass vaults decides the order of the result.
type Object struct {
	keys   []string
	values map[string]any
}

func newObject(pairs ...any) *Object {
	o := &Object{values: map[string]any{}}
	for i := 0; i < len(pairs); i += 2 {
		o.set(pairs[i].(string), pairs[i+1])
	}
	return o
}

func (o *Object) get(key string) any {
	if o == nil {
		return nil
	}
	return o.values[key]
}

func (o *Object) set(key string, v any) {
	if _, ok := o.values[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.values[key] = v
}

func (o *Object) remove(key string) {
	if o == nil {
		return
	}
	if _, ok := o.values[key]; ok {
		delete(o.values, key)
		o.keys = slices.DeleteFunc(o.keys, func(k string) bool { return k == key })
	}
}

// Lenient accessors: a missing or oddly typed value reads as empty.

func (o *Object) obj(key string) *Object { v, _ := o.get(key).(*Object); return v }
func (o *Object) arr(key string) []any   { v, _ := o.get(key).([]any); return v }
func (o *Object) str(key string) string  { v, _ := o.get(key).(string); return v }
func (o *Object) flag(key string) bool   { v, _ := o.get(key).(bool); return v }

func (o *Object) num(key string) float64 {
	switch n := o.get(key).(type) {
	case json.Number:
		f, _ := n.Float64()
		return f
	case int: // set by toBitwarden
		return float64(n)
	}
	return 0
}

// objects returns the elements of an array that are objects.
func (o *Object) objects(key string) []*Object {
	var out []*Object
	for _, v := range o.arr(key) {
		if x, ok := v.(*Object); ok {
			out = append(out, x)
		}
	}
	return out
}

func clone(v any) any {
	switch v := v.(type) {
	case *Object:
		if v == nil {
			return v
		}
		c := newObject()
		for _, k := range v.keys {
			c.set(k, clone(v.values[k]))
		}
		return c
	case []any:
		c := make([]any, len(v))
		for i := range v {
			c[i] = clone(v[i])
		}
		return c
	}
	return v
}

func (o *Object) clone() *Object { return clone(o).(*Object) }

func parseJSON(data []byte) (any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8 text")
	}
	// Decode token by token to keep the key order; numbers stay as written.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the JSON document")
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 500 {
		return nil, errors.New("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		o := newObject()
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := parseValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			o.set(key.(string), v)
		}
		_, err := dec.Token()
		return o, err
	case json.Delim('['):
		a := []any{}
		for dec.More() {
			v, err := parseValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err := dec.Token()
		return a, err
	}
	return tok, nil
}

// encoder writes JSON laid out like Python's json.dumps(ensure_ascii=False).
type encoder struct {
	strings.Builder
	indent bool
	sorted bool
}

func encode(v any, indent, sorted bool) string {
	e := &encoder{indent: indent, sorted: sorted}
	e.value(v, 0)
	return e.String()
}

func (e *encoder) newline(level int) {
	if e.indent {
		e.WriteByte('\n')
		e.WriteString(strings.Repeat("  ", level))
	}
}

func (e *encoder) comma() {
	e.WriteByte(',')
	if !e.indent {
		e.WriteByte(' ')
	}
}

func (e *encoder) value(v any, level int) {
	switch v := v.(type) {
	case nil:
		e.WriteString("null")
	case bool, int, json.Number:
		fmt.Fprint(e, v)
	case string:
		e.quote(v)
	case []any:
		if len(v) == 0 {
			e.WriteString("[]")
			return
		}
		e.WriteByte('[')
		for i, x := range v {
			if i > 0 {
				e.comma()
			}
			e.newline(level + 1)
			e.value(x, level+1)
		}
		e.newline(level)
		e.WriteByte(']')
	case *Object:
		if v == nil {
			e.WriteString("null")
			return
		}
		if len(v.keys) == 0 {
			e.WriteString("{}")
			return
		}
		keys := v.keys
		if e.sorted {
			keys = slices.Sorted(slices.Values(keys))
		}
		e.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				e.comma()
			}
			e.newline(level + 1)
			e.quote(k)
			e.WriteString(": ")
			e.value(v.values[k], level+1)
		}
		e.newline(level)
		e.WriteByte('}')
	default:
		panic(fmt.Sprintf("cannot encode %T", v))
	}
}

func (e *encoder) quote(s string) {
	e.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			e.WriteByte('\\')
			e.WriteRune(r)
		case '\n':
			e.WriteString(`\n`)
		case '\r':
			e.WriteString(`\r`)
		case '\t':
			e.WriteString(`\t`)
		case '\b':
			e.WriteString(`\b`)
		case '\f':
			e.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(e, `\u%04x`, r)
			} else {
				e.WriteRune(r)
			}
		}
	}
	e.WriteByte('"')
}
