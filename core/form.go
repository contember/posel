package core

import (
	"bytes"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

func init() {
	Register("body.form", func() any { return new(FormBody) })
	Register("body.multipart", func() any { return new(MultipartBody) })
}

// maxFormFields is far above what a form has. Each one costs more memory than it takes in the body.
const maxFormFields = 1000

// FormBody reads `application/x-www-form-urlencoded`. Values have no type.
type FormBody struct{}

func (FormBody) Operations() []string { return nil }

func (FormBody) Read(contentType string, body []byte) (*Document, error) {
	if err := RequireType(contentType, "application/x-www-form-urlencoded"); err != nil {
		return nil, err
	}
	if bytes.ContainsFunc(body, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return nil, errors.New("a character that a form must escape")
	}
	if bytes.Count(body, []byte("&")) >= maxFormFields {
		return nil, errors.New("too many fields")
	}
	params, ok := parsePairs(string(body), lineCharacters)
	if !ok {
		return nil, errors.New("not a form in its plain spelling")
	}
	fields := paramFields(params)
	return &Document{Fields: fields}, oneSpelling(fields)
}

// oneSpelling refuses names that differ only in case: a vendor may take them for one.
func oneSpelling(fields []Field) error {
	seen := map[string]string{}
	for _, f := range fields {
		fold := foldCase(f.Path)
		if other, ok := seen[fold]; ok && other != f.Path {
			return errors.New("two spellings of one field")
		}
		seen[fold] = f.Path
	}
	return nil
}

// MultipartBody reads `multipart/form-data` in the one spelling that every parser takes the same way. A part without a
// file name is a value. Of a file the rules see `name.filename`, `name.type` and `name.size`, never its content.
type MultipartBody struct{}

func (MultipartBody) Operations() []string { return nil }

var (
	multipartType = regexp.MustCompile(`\A(?i:multipart/form-data; ?boundary)=(?:([A-Za-z0-9._-]{1,70})|"([A-Za-z0-9._-]{1,70})")\z`)
	disposition   = regexp.MustCompile(`\Aform-data; name="([^"]*)"(?:; filename="([^"]+)")?\z`)
	// Some clients write a character of a name like this, and only some servers read it back.
	escapedInName = regexp.MustCompile(`(?i)%(22|0a|0d)|&#`)
)

func (MultipartBody) Read(contentType string, body []byte) (*Document, error) {
	m := multipartType.FindStringSubmatch(contentType)
	if m == nil {
		return nil, errors.New("unexpected content type")
	}
	// Any other place with the delimiter would be the end of a part to some parsers, so the body is cut at each and what
	// is left must have the shape of a whole part.
	parts := bytes.SplitN(body, []byte("--"+m[1]+m[2]), maxFormFields+3)
	last := len(parts) - 1
	if last < 2 || last > maxFormFields+1 || len(parts[0]) != 0 || string(parts[last]) != "--" && string(parts[last]) != "--\r\n" {
		return nil, errors.New("not a whole multipart body")
	}
	doc := &Document{}
	for _, part := range parts[1:last] {
		fields, err := readPart(part)
		if err != nil {
			return nil, err
		}
		doc.Fields = append(doc.Fields, fields...)
	}
	return doc, oneSpelling(doc.Fields)
}

// readPart takes what stands between two delimiters.
func readPart(part []byte) ([]Field, error) {
	head, content, ok := bytes.Cut(part, []byte("\r\n\r\n"))
	lines, opened := bytes.CutPrefix(head, []byte("\r\n"))
	content, closed := bytes.CutSuffix(content, []byte("\r\n"))
	if !ok || !opened || !closed {
		return nil, errors.New("not a whole part")
	}
	header := map[string]string{}
	for _, line := range strings.Split(string(lines), "\r\n") {
		name, value, ok := strings.Cut(line, ": ")
		name = strings.ToLower(name)
		// Any other header could change what the content means, such as Content-Transfer-Encoding.
		if !ok || name != "content-disposition" && name != "content-type" || header[name] != "" || value == "" || hasControl(value, "") || !utf8.ValidString(value) {
			return nil, errors.New("unexpected header of a part")
		}
		header[name] = value
	}
	m := disposition.FindStringSubmatch(header["content-disposition"])
	// A dot leads to what is known of a file, so a value must not be called like that.
	if m == nil || !plainName(m[1]) || strings.Contains(m[1], ".") {
		return nil, errors.New("unexpected name of a part")
	}
	name, file := m[1], m[2]
	if file == "" {
		// Some servers take any part with a type for a file, and the value would be missing there.
		if header["content-type"] != "" {
			return nil, errors.New("a value with a type")
		}
		if !utf8.Valid(content) || hasControl(string(content), lineCharacters) {
			return nil, errors.New("not plain text")
		}
		return []Field{{Path: name, Value: string(content)}}, nil
	}
	// Some servers cut a name at a slash, or look for a second `name` behind a semicolon.
	if strings.ContainsAny(file, `/\;`) || strings.Trim(file, ". ") == "" || escapedInName.MatchString(file) {
		return nil, errors.New("unexpected name of a file")
	}
	kind, _, _ := strings.Cut(strings.ToLower(header["content-type"]), ";")
	if !mediaType.MatchString(kind) || RequireType(header["content-type"], kind) != nil {
		return nil, errors.New("unexpected type of a file")
	}
	return []Field{
		{Path: name + ".filename", Value: file},
		{Path: name + ".type", Value: kind},
		{Path: name + ".size", Value: strconv.Itoa(len(content))},
	}, nil
}

var (
	_ BodyFormat = (*FormBody)(nil)
	_ BodyFormat = (*MultipartBody)(nil)
)
