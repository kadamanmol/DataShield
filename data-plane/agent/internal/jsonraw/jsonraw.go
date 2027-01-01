// Package jsonraw walks JSON and reports where each string, number, object and array sits in the
// raw bytes, so a caller can replace one value and leave every other byte as it was (the MCP
// proxy's redaction, `mcp install` rewriting an AI tool's config).
package jsonraw

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
)

// PathElem is one step into a JSON value: an object member (key) or an array element (index).
type PathElem struct {
	Key   string // the member's key, when Obj
	Index int    // the element's index, when not Obj
	Obj   bool
}

// Token is a string, number, object or array in the raw JSON. true, false and null are not
// reported.
type Token struct {
	Start, End int // raw span: a string includes its quotes, an object or array its brackets
	Kind       Kind
	IsKey      bool       // a string that is an object member's key
	Path       []PathElem // where the value sits; for a key, the object that holds it
}

// Kind is what a token is.
type Kind byte

// Token kinds.
const (
	String Kind = 's'
	Number Kind = 'n'
	Object Kind = '{' // reported after its members, with its whole span
	Array  Kind = '['
)

// IsString reports a string token (a key or a value).
func (t Token) IsString() bool { return t.Kind == String }

// ErrBadJSON is returned for input that is not one JSON value.
var ErrBadJSON = errors.New("jsonraw: malformed JSON")

// maxDepth bounds nesting, as encoding/json does.
const maxDepth = 10000

// Walk calls fn for every string (keys included) and number in raw, in document order, and for
// every object and array once its closing bracket is read. The path slice is reused between
// calls: copy it to keep it.
func Walk(raw []byte, fn func(t Token)) error {
	w := walker{raw: raw, fn: fn}
	i, err := w.value(w.skip(0), 0)
	if err != nil {
		return err
	}
	if w.skip(i) != len(raw) {
		return ErrBadJSON
	}
	return nil
}

type walker struct {
	raw  []byte
	fn   func(Token)
	path []PathElem
}

func (w *walker) skip(i int) int {
	for i < len(w.raw) {
		switch w.raw[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func (w *walker) value(i, depth int) (int, error) {
	if i >= len(w.raw) || depth > maxDepth {
		return 0, ErrBadJSON
	}
	switch c := w.raw[i]; {
	case c == '{':
		end, err := w.object(i+1, depth)
		if err == nil {
			w.fn(Token{Start: i, End: end, Kind: Object, Path: w.path})
		}
		return end, err
	case c == '[':
		end, err := w.array(i+1, depth)
		if err == nil {
			w.fn(Token{Start: i, End: end, Kind: Array, Path: w.path})
		}
		return end, err
	case c == '"':
		end, err := w.str(i)
		if err != nil {
			return 0, err
		}
		w.fn(Token{Start: i, End: end, Kind: String, Path: w.path})
		return end, nil
	case c == '-' || (c >= '0' && c <= '9'):
		end := i + 1
		for end < len(w.raw) && bytes.IndexByte([]byte("0123456789+-.eE"), w.raw[end]) >= 0 {
			end++
		}
		w.fn(Token{Start: i, End: end, Kind: Number, Path: w.path})
		return end, nil
	default:
		for _, lit := range []string{"true", "false", "null"} {
			if bytes.HasPrefix(w.raw[i:], []byte(lit)) {
				return i + len(lit), nil
			}
		}
		return 0, ErrBadJSON
	}
}

func (w *walker) object(i, depth int) (int, error) {
	i = w.skip(i)
	if i < len(w.raw) && w.raw[i] == '}' {
		return i + 1, nil
	}
	for {
		if i >= len(w.raw) || w.raw[i] != '"' {
			return 0, ErrBadJSON
		}
		end, err := w.str(i)
		if err != nil {
			return 0, err
		}
		w.fn(Token{Start: i, End: end, Kind: String, IsKey: true, Path: w.path})
		key, err := DecodeString(w.raw[i:end])
		if err != nil {
			return 0, err
		}
		i = w.skip(end)
		if i >= len(w.raw) || w.raw[i] != ':' {
			return 0, ErrBadJSON
		}
		w.path = append(w.path, PathElem{Key: key, Obj: true})
		i, err = w.value(w.skip(i+1), depth+1)
		w.path = w.path[:len(w.path)-1]
		if err != nil {
			return 0, err
		}
		i = w.skip(i)
		if i >= len(w.raw) {
			return 0, ErrBadJSON
		}
		switch w.raw[i] {
		case ',':
			i = w.skip(i + 1)
		case '}':
			return i + 1, nil
		default:
			return 0, ErrBadJSON
		}
	}
}

func (w *walker) array(i, depth int) (int, error) {
	i = w.skip(i)
	if i < len(w.raw) && w.raw[i] == ']' {
		return i + 1, nil
	}
	for n := 0; ; n++ {
		w.path = append(w.path, PathElem{Index: n})
		var err error
		i, err = w.value(i, depth+1)
		w.path = w.path[:len(w.path)-1]
		if err != nil {
			return 0, err
		}
		i = w.skip(i)
		if i >= len(w.raw) {
			return 0, ErrBadJSON
		}
		switch w.raw[i] {
		case ',':
			i = w.skip(i + 1)
		case ']':
			return i + 1, nil
		default:
			return 0, ErrBadJSON
		}
	}
}

// str returns the offset just past the string that starts at i (at its opening quote).
func (w *walker) str(i int) (int, error) {
	for j := i + 1; j < len(w.raw); j++ {
		switch w.raw[j] {
		case '\\':
			j++
		case '"':
			return j + 1, nil
		}
	}
	return 0, ErrBadJSON
}

// DecodeString turns a raw JSON string Token (with quotes) into its text.
func DecodeString(raw []byte) (string, error) {
	if len(raw) < 2 {
		return "", ErrBadJSON
	}
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw[1 : len(raw)-1]), nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", ErrBadJSON
	}
	return s, nil
}

// EncodeString writes s as a JSON string without HTML escaping (encoding/json's default would
// turn <, > and & into \u003c and friends).
func EncodeString(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// PathIs reports whether p is exactly the given keys and indexes (string for a key, int for an
// index, nil for any one step).
func PathIs(p []PathElem, want ...any) bool {
	if len(p) != len(want) {
		return false
	}
	for i, w := range want {
		switch v := w.(type) {
		case nil:
		case string:
			if !p[i].Obj || p[i].Key != v {
				return false
			}
		case int:
			if p[i].Obj || p[i].Index != v {
				return false
			}
		}
	}
	return true
}

// PathString is for tests and debugging.
func PathString(p []PathElem) string {
	var b bytes.Buffer
	for _, e := range p {
		if e.Obj {
			b.WriteString("." + e.Key)
		} else {
			b.WriteString("[" + strconv.Itoa(e.Index) + "]")
		}
	}
	return b.String()
}

// Edit replaces raw[Start:End] with New.
type Edit struct {
	Start, End int
	New        []byte
}

// Splice applies edits that don't overlap (in any order) and returns a new slice.
func Splice(raw []byte, edits []Edit) []byte {
	es := append([]Edit(nil), edits...)
	sort.SliceStable(es, func(i, j int) bool { return es[i].Start < es[j].Start })
	var b bytes.Buffer
	b.Grow(len(raw))
	last := 0
	for _, e := range es {
		b.Write(raw[last:e.Start])
		b.Write(e.New)
		last = e.End
	}
	b.Write(raw[last:])
	return b.Bytes()
}
