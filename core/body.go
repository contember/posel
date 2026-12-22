package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
)

// Document is a request body as the rules see it.
type Document struct {
	// Operation is set by formats that carry the operation in the body.
	Operation string
	Fields    []Field
}

// has says whether the body has a field of this name, in any case.
func (d *Document) has(name string) bool {
	return d != nil && slices.ContainsFunc(d.Fields, func(f Field) bool { return strings.EqualFold(f.Path, name) })
}

func (d *Document) Value(path string) string {
	for _, f := range d.Fields {
		if f.Path == path {
			return f.Value
		}
	}
	return ""
}

// BodyFormat reads a whole body into fields. Modules live in the namespace `posel.body`. It must refuse any body that
// two parsers could read differently; what it returns is what the grant is judged on.
type BodyFormat interface {
	Read(contentType string, body []byte) (*Document, error)
}

func init() {
	caddy.RegisterModule(JSONBody{})
	caddy.RegisterModule(FormBody{})
}

// JSONBody reads `application/json`.
type JSONBody struct{}

func (JSONBody) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.body.json", New: func() caddy.Module { return new(JSONBody) }}
}

func (JSONBody) Read(contentType string, body []byte) (*Document, error) {
	if err := RequireType(contentType, "application/json"); err != nil {
		return nil, err
	}
	fields, err := FlattenJSON(body)
	return &Document{Fields: fields}, err
}

// FormBody reads `application/x-www-form-urlencoded`.
type FormBody struct{}

func (FormBody) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.body.form", New: func() caddy.Module { return new(FormBody) }}
}

func (FormBody) Read(contentType string, body []byte) (*Document, error) {
	if err := RequireType(contentType, "application/x-www-form-urlencoded"); err != nil {
		return nil, err
	}
	params, ok := parsePairs(string(body), true)
	if !ok {
		return nil, errors.New("not a canonical form")
	}
	return &Document{Fields: paramFields(params)}, nil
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

const maxJSONDepth = 32

// FlattenJSON lists the leaves of a JSON document. It refuses what parsers disagree on: a repeated key, keys that
// differ only in case, broken Unicode and data after the document.
func FlattenJSON(data []byte) ([]Field, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out []Field
	if err := flatten(dec, "", "", 0, &out); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the document")
	}
	return out, nil
}

func flatten(dec *json.Decoder, path, at string, depth int, out *[]Field) error {
	if depth > maxJSONDepth {
		return errors.New("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case json.Delim:
		empty := true
		seen := map[string]bool{}
		for n := 0; dec.More(); n++ {
			empty = false
			child, childAt := path+"[]", fmt.Sprintf("%s[%d]", at, n)
			if v == '{' {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok || key == "" || strings.ContainsAny(key, ".[]*\uFFFD") {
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
			if err := flatten(dec, child, childAt, depth+1, out); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		if empty {
			*out = append(*out, Field{Path: path, At: at, Kind: Empty})
		}
	case string:
		// Go replaces an unpaired surrogate; another parser may keep it.
		if strings.ContainsRune(v, utf8.RuneError) {
			return errors.New("broken Unicode")
		}
		*out = append(*out, Field{Path: path, At: at, Value: v, Kind: String})
	case json.Number:
		*out = append(*out, Field{Path: path, At: at, Value: v.String(), Kind: Number})
	case bool:
		*out = append(*out, Field{Path: path, At: at, Value: fmt.Sprint(v), Kind: Bool})
	case nil:
		*out = append(*out, Field{Path: path, At: at, Kind: Null})
	}
	return nil
}

var (
	_ BodyFormat = (*JSONBody)(nil)
	_ BodyFormat = (*FormBody)(nil)
)
