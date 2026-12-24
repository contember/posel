package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Document is a request body as the rules see it.
type Document struct {
	// Operation is set by formats that carry the operation in the body.
	Operation string
	Fields    []Field
}

// has says whether the body has something under this name, in any case: `item` also stands for `item.id` and `item[]`.
func (d *Document) has(name string) bool {
	return d != nil && slices.ContainsFunc(d.Fields, func(f Field) bool { return strings.EqualFold(topName(f.Path), topName(name)) })
}

func topName(path string) string {
	if i := strings.IndexAny(path, ".["); i > 0 {
		return path[:i]
	}
	return path
}

// Value is the field's value, or "" when there is none.
func (d *Document) Value(path string) string {
	for _, f := range d.Fields {
		if f.Path == path {
			return f.Value
		}
	}
	return ""
}

// BodyFormat reads a whole body into fields. Its modules are of the kind `body`. It must refuse any body that
// two parsers could read differently; what it returns is what the grant is judged on.
type BodyFormat interface {
	Read(contentType string, body []byte) (*Document, error)
	// Operations lists what a grant's `operation` can name; nil when the format has none.
	Operations() []string
}

func init() { Register("body.json", func() any { return new(JSONBody) }) }

// JSONBody reads `application/json`.
type JSONBody struct{}

func (JSONBody) Operations() []string { return nil }

func (JSONBody) Read(contentType string, body []byte) (*Document, error) {
	if err := RequireType(contentType, "application/json"); err != nil {
		return nil, err
	}
	fields, err := FlattenJSON(body)
	return &Document{Fields: fields}, err
}

// RequireType accepts one of the media types, in UTF-8 only.
func RequireType(contentType string, allowed ...string) error {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return err
	}
	for name, value := range params {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return fmt.Errorf("unexpected content type parameter")
		}
	}
	for _, a := range allowed {
		if mediaType == a {
			return nil
		}
	}
	return fmt.Errorf("unexpected content type")
}

// Every leaf keeps its whole path, so a small body could take a thousand times its size in memory.
const (
	maxJSONDepth  = 32
	maxJSONLeaves = 10_000
	maxJSONKey    = 256
	maxJSONPaths  = 4 << 20
)

// FlattenJSON lists the leaves of a JSON document. It refuses what parsers disagree on: a repeated key, keys that
// differ only in case, broken Unicode and data after the document.
func FlattenJSON(data []byte) ([]Field, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8")
	}
	if !pairsSurrogates(data) {
		return nil, errors.New("broken Unicode")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	f := flattener{dec: dec}
	if err := f.value("", "", 0); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the document")
	}
	return f.out, nil
}

// pairsSurrogates reports whether every escaped surrogate of a JSON document has its other half. Go replaces a lone one
// with U+FFFD, another parser may keep it. A backslash stands only in a string there, or the document does not parse.
func pairsSurrogates(data []byte) bool {
	for {
		i := bytes.IndexByte(data, '\\')
		if i < 0 {
			return true
		}
		data = data[i:]
		r, ok := escapedUnit(data)
		if !ok {
			data = data[min(2, len(data)):]
			continue
		}
		data = data[6:]
		if !utf16.IsSurrogate(r) {
			continue
		}
		if low, ok := escapedUnit(data); !ok || utf16.DecodeRune(r, low) == utf8.RuneError {
			return false
		}
		data = data[6:]
	}
}

// escapedUnit reads the `\uXXXX` that data starts with.
func escapedUnit(data []byte) (rune, bool) {
	if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
		return 0, false
	}
	n, err := strconv.ParseUint(string(data[2:6]), 16, 16)
	return rune(n), err == nil
}

type flattener struct {
	dec   *json.Decoder
	out   []Field
	paths int
}

func (f *flattener) leaf(field Field) error {
	f.paths += len(field.Path) + len(field.At)
	if len(f.out) == maxJSONLeaves || f.paths > maxJSONPaths {
		return errors.New("too many fields")
	}
	f.out = append(f.out, field)
	return nil
}

func (f *flattener) value(path, at string, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("nested too deeply")
	}
	dec := f.dec
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case json.Delim:
		empty := true
		seen := map[string]bool{}
		item := path + "[]"
		for n := 0; dec.More(); n++ {
			empty = false
			child, childAt := item, ""
			if v == '[' {
				childAt = at + "[" + strconv.Itoa(n) + "]"
			} else {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok || key == "" || len(key) > maxJSONKey || strings.ContainsAny(key, ".[]*\uFFFD") {
					return errors.New("unsupported field name")
				}
				if fold := strings.ToLower(key); seen[fold] {
					return errors.New("repeated field")
				} else {
					seen[fold] = true
				}
				child, childAt = key, key
				if path != "" {
					child, childAt = path+"."+key, at+"."+key
				}
			}
			if err := f.value(child, childAt, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		if empty {
			kind := EmptyObject
			if v == '[' {
				kind = EmptyArray
			}
			return f.leaf(Field{Path: path, At: at, Kind: kind})
		}
	case string:
		return f.leaf(Field{Path: path, At: at, Value: v, Kind: String})
	case json.Number:
		return f.leaf(Field{Path: path, At: at, Value: v.String(), Kind: Number})
	case bool:
		return f.leaf(Field{Path: path, At: at, Value: strconv.FormatBool(v), Kind: Bool})
	case nil:
		return f.leaf(Field{Path: path, At: at, Kind: Null})
	}
	return nil
}

var _ BodyFormat = (*JSONBody)(nil)
