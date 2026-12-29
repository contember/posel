package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"
)

// Whatever is accepted means the same to every reader: decoding changes no structure and cleaning changes nothing.
func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"/", "/a/b", "/a/%2E%2E/b", "/a%2Fb", "/a//b", "/a/b/", "/a?b=c", "/%C3%A1", "/a;b/c", "/a/b?x=1&x=2"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		target, failure := ParseTarget(raw)
		if failure != nil {
			return
		}
		u, err := url.ParseRequestURI(raw)
		if err != nil {
			t.Fatalf("Go cannot read %q: %v", raw, err)
		}
		if got := "/" + strings.Join(target.Segments, "/"); got != u.Path {
			t.Fatalf("%q: we read %q, Go reads %q", raw, got, u.Path)
		}
		if clean := path.Clean(u.Path); clean != u.Path && clean+"/" != u.Path {
			t.Fatalf("%q cleans to %q", raw, clean)
		}
		if u.EscapedPath() != target.Path || strings.Count(target.Path, "/") != len(target.Segments) {
			t.Fatalf("%q has more than one spelling", raw)
		}
	})
}

// An accepted JSON body has the leaves that Go's own decoder sees.
func FuzzFlattenJSON(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `{"a":{"b":[1,"x",null]}}`, `{"a":1,"A":2}`, `[]`, `{"a":1}{}`, `{"a":1}}{"a":9}`, `{"a":1}]`, `{"a.b":1}`, `"\ud800"`, `"\ud83d\ude00\ufffd\\"`, `"\`, `"\u`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		fields, err := FlattenJSON(raw)
		if err != nil {
			return
		}
		if !json.Valid(raw) {
			t.Fatalf("accepted %q, which is not one JSON document", raw)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var doc any
		if err := dec.Decode(&doc); err != nil {
			t.Fatalf("Go refuses %q: %v", raw, err)
		}
		if n := leaves(doc); n != len(fields) {
			t.Fatalf("%q: we see %d values, Go %d", raw, len(fields), n)
		}
	})
}

// U+FFFD itself is a character like any other. Go also reads a lone surrogate as one, and that is refused.
func TestSurrogatesComeInPairs(t *testing.T) {
	for raw, want := range map[string]string{
		"\ufffd":             "\ufffd",
		`a\ufffd\uFFFD`:      "a\ufffd\ufffd",
		`\ud83d\uDE00\n`:     "😀\n",
		`\\ud800`:            `\ud800`,
		`\\\ud83d\ude00`:     `\😀`,
		`\ud800`:             "",
		`\ud800x`:            "",
		`\udc00`:             "",
		`\ud800\ud800`:       "",
		`\ud800\\udc00`:      "",
		`\ude00\ud83d`:       "",
		`\ud83d\ude00\ud83d`: "",
		`\\\ud800`:           "",
	} {
		fields, err := FlattenJSON([]byte(`{"a":"` + raw + `"}`))
		if want == "" {
			if err == nil {
				t.Errorf("%s was accepted as %q", raw, fields[0].Value)
			}
		} else if err != nil || fields[0].Value != want {
			t.Errorf("%s: %v %v, want %q", raw, fields, err, want)
		}
	}
	if _, err := FlattenJSON([]byte(`{"\ud800":1}`)); err == nil {
		t.Error("a name with a lone surrogate was accepted")
	}
}

func leaves(v any) int {
	n := 0
	switch v := v.(type) {
	case map[string]any:
		for _, c := range v {
			n += leaves(c)
		}
	case []any:
		for _, c := range v {
			n += leaves(c)
		}
	}
	return max(n, 1)
}

// However an answer is cut into pieces, the secret does not pass and the length does not change.
func FuzzMask(f *testing.F) {
	f.Add("before secret-value-1 after", 3)
	f.Add("secret-value-secret-value-1", 7)
	f.Add(`{"a":"\u0073ecret\u002Dvalue\u002d1"}`, 5)
	f.Add("a=%73ecret-value%2D1&b=%", 5)
	f.Add("&#0115;ecret&hyphen;value&#45;&#x31;<", 5)
	f.Add("secret-value&#451 secret&#45value-1", 5)
	f.Add("secret-value&#"+strings.Repeat("0", 45)+"45;1", 5)
	f.Fuzz(func(t *testing.T, text string, size int) {
		const secret = "secret-value-1"
		for name, in := range map[string]io.Reader{"whole": strings.NewReader(text), "bytes": iotest.OneByteReader(strings.NewReader(text)), "halves": iotest.HalfReader(strings.NewReader(text))} {
			r := newMaskReader(io.NopCloser(in), []string{secret}, func() {})
			var out bytes.Buffer
			_, err := io.CopyBuffer(struct{ io.Writer }{&out}, struct{ io.Reader }{r}, make([]byte, 1+uint(size)%64))
			suspect := errors.Is(err, errSuspect)
			if err != nil && !suspect {
				t.Fatal(err)
			}
			var inJSON string
			_ = json.Unmarshal([]byte(`"`+out.String()+`"`), &inJSON)
			inQuery, _ := url.QueryUnescape(out.String())
			inHTML := html.UnescapeString(out.String())
			if !suspect && out.Len() != len(text) || strings.Contains(out.String()+"\n"+inJSON+"\n"+inQuery+"\n"+inHTML, secret) {
				t.Fatalf("%s: %q became %q", name, text, out.String())
			}
			if !strings.Contains(text, secret[:4]) && !strings.ContainsAny(text, escapeStarts) && !suspect && out.String() != text {
				t.Fatalf("%s: %q became %q", name, text, out.String())
			}
		}
	})
}

// A server may spell what it echoes by any escapes of JSON, a URL or HTML, also mixed.
func TestMaskKnowsEscapes(t *testing.T) {
	const secret = `a+b/c==~ "é\n&😀%2B`
	units := func(format string) (out string) {
		for _, u := range utf16.Encode([]rune(secret)) {
			out += fmt.Sprintf(format, u)
		}
		return out
	}
	quoted, _ := json.Marshal(secret)
	inJSON := strings.Trim(string(quoted), `"`)
	percents := strings.ReplaceAll(url.QueryEscape(secret), "+", "%20")
	for name, spelling := range map[string]string{
		"as it is":           secret,
		"JSON":               inJSON,
		"JSON with \\/":      strings.ReplaceAll(inJSON, "/", `\/`),
		"JSON, all, lower":   units(`\u%04x`),
		"JSON, all, upper":   units(`\u%04X`),
		"JSON, plus, upper":  strings.Replace(inJSON, "+", `\u002B`, 1),
		"query":              url.QueryEscape(secret),
		"query, lower":       regexp.MustCompile(`%..`).ReplaceAllStringFunc(url.QueryEscape(secret), strings.ToLower),
		"path":               percents,
		"path, plus as is":   url.PathEscape(secret),
		"HTML":               html.EscapeString(secret),
		"HTML, plus, number": strings.Replace(html.EscapeString(secret), "+", "&#x2B;", 1),
		"HTML, names":        strings.NewReplacer("+", "&plus;", "/", "&sol;", "=", "&equals;", "é", "&eacute;", "&", "&amp;").Replace(secret),
		"HTML, zeros":        strings.Replace(secret, "+", "&#0000000000043;", 1),
		"HTML, no semicolon": strings.Replace(secret, "+", "&#43", 1),
		"HTML in JSON":       strings.NewReplacer("+", `\u0026plus;`, "/", `\u0026#x00002f;`).Replace(inJSON),
		"mixed":              strings.Replace(strings.Replace(inJSON, "+", "%2b", 1), "/", `\u002f`, 1),
	} {
		want := "<" + strings.Repeat("*", len(spelling)) + `>\u002`
		for _, in := range []io.Reader{strings.NewReader("<" + spelling + `>\u002`), iotest.OneByteReader(strings.NewReader("<" + spelling + `>\u002`))} {
			got, err := io.ReadAll(newMaskReader(io.NopCloser(in), secretsToMask([]string{"", secret, "a+b"}), func() {}))
			if err != nil || string(got) != want {
				t.Errorf("%s: %s became %s %v", name, spelling, got, err)
			}
		}
	}
	// Nothing is held back from a stream that no secret has begun in.
	in, out := io.Pipe()
	r := newMaskReader(in, []string{secret}, func() {})
	go func() { _, _ = io.WriteString(out, `data: \d+ 100% & more`+"\n\n") }()
	buf := make([]byte, 99)
	if n, err := r.Read(buf); err != nil || string(buf[:n]) != `data: \d+ 100% & more`+"\n\n" {
		t.Errorf("%q %v", buf[:n], err)
	}
}

// An answer is text in UTF-8, however its characters are cut on the way.
func TestTextReader(t *testing.T) {
	for in, want := range map[string]string{"": "", "é 😀 \ufffd": "é 😀 \ufffd", "é\x00é": "é", "é\xe9 ": "é", "é\xf0\x9f\x98": "é", "é\xf0\x9f\x98 ": "é", "\xff\xfea\x00": ""} {
		got, err := io.ReadAll(newMaskReader(&textReader{ReadCloser: io.NopCloser(iotest.OneByteReader(strings.NewReader(in)))}, nil, func() {}))
		if string(got) != want || errors.Is(err, errSuspect) != (in != want) {
			t.Errorf("%q became %q %v", in, got, err)
		}
	}
	for name, number := range map[string]string{"decimal": "&#" + strings.Repeat("0", 45) + "43;", "hexadecimal": "&#x" + strings.Repeat("0", 45) + "2B;"} {
		in := "<a" + number + "b>"
		for _, src := range []io.Reader{strings.NewReader(in), iotest.OneByteReader(strings.NewReader(in))} {
			got, err := io.ReadAll(newMaskReader(io.NopCloser(src), []string{"a+b"}, func() {}))
			if !errors.Is(err, errSuspect) || !strings.HasPrefix("<", string(got)) {
				t.Errorf("%s: %q %v", name, got, err)
			}
		}
	}
	// Only a number may have any length.
	name := "/?x=a&" + strings.Repeat("name", 20) + "=1"
	if got, err := io.ReadAll(newMaskReader(io.NopCloser(strings.NewReader(name)), []string{"a+b"}, func() {})); err != nil || string(got) != name {
		t.Errorf("%q %v", got, err)
	}
}

func TestRules(t *testing.T) {
	number := func(s string) *json.Number { n := json.Number(s); return &n }
	for _, c := range []struct {
		rule  Rule
		field Field
		want  bool
	}{
		{Rule{Max: number("10")}, Field{Value: "10", Kind: Number}, true},
		{Rule{Max: number("10")}, Field{Value: "10.000000001", Kind: Number}, false},
		{Rule{Max: number("10")}, Field{Value: "-1", Kind: Number}, false},
		{Rule{Max: number("10")}, Field{Value: "1e1", Kind: Number}, false},
		{Rule{Max: number("10")}, Field{Value: "5", Kind: String}, false},
		{Rule{Max: number("10")}, Field{Value: "5", Kind: Text}, true},
		{Rule{Max: number("10")}, Field{Value: "05", Kind: Text}, false},
		{Rule{Max: number("10")}, Field{Kind: Null}, false},
		{Rule{In: []json.RawMessage{[]byte(`"1"`)}}, Field{Value: "1", Kind: Number}, false},
		{Rule{In: []json.RawMessage{[]byte(`false`)}}, Field{Value: "false", Kind: String}, false},
		{Rule{Pattern: new("a|b")}, Field{Value: "ab", Kind: String}, false},
		{Rule{Pattern: new("a")}, Field{Value: "a\n", Kind: String}, false},
		{Rule{MaxLength: new(2)}, Field{Value: "áé", Kind: String}, true},
		{Rule{EmptyArray: true}, Field{Kind: EmptyArray}, true},
		{Rule{EmptyArray: true}, Field{Kind: EmptyObject}, false},
		{Rule{EmptyArray: true}, Field{Kind: Null}, false},
		{Rule{EmptyArray: true}, Field{Kind: String}, false},
		{Rule{EmptyArray: true}, Field{Kind: Text}, false},
		{Rule{Pattern: new("")}, Field{Kind: EmptyArray}, false},
	} {
		if err := c.rule.prepare(); err != nil {
			t.Fatal(err)
		}
		if got := c.rule.allows(c.field); got != c.want {
			t.Errorf("%+v with %+v: %v", c.rule, c.field, got)
		}
	}
}

func TestRulesOnStructure(t *testing.T) {
	for _, c := range []struct {
		name string
		body string
		want string
	}{
		{"every element is complete", `{"lines":[{"sku":"a","n":1,"tags":["x"]},{"sku":"b","n":2,"tags":["y"]}]}`, ""},
		{"one element lacks a field", `{"lines":[{"sku":"a","n":1,"tags":["x"]},{"sku":"b","tags":["y"]}]}`, "lines[].n"},
		{"one element lacks an array", `{"lines":[{"sku":"a","n":1,"tags":["x"]},{"sku":"b","n":1}]}`, "lines[].tags[]"},
		{"the narrower subtree in other letters", `{"lines":[{"sku":"a","n":1,"tags":["x"]}],"data":{"Pay":{"amount":1000}}}`, "data.Pay.amount"},
		{"the exact rule in other letters", `{"lines":[{"sku":"a","n":1,"tags":["x"]}],"data":{"\u212aind":"b"}}`, "data.\u212aind"},
		{"the narrower subtree decides", `{"lines":[{"sku":"a","n":1,"tags":["x"]}],"data":{"pay":{"amount":1000}}}`, "data.pay.amount"},
	} {
		limit := json.Number("100")
		rules := Rules{"lines[].sku": {}, "lines[].n": {}, "lines[].tags[]": {}, "data.**": {}, "data.pay.**": {Max: &limit}, "data.kind": {Optional: true, In: []json.RawMessage{[]byte(`"a"`)}}}
		if err := rules.prepare(); err != nil {
			t.Fatal(err)
		}
		fields, err := FlattenJSON([]byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		for range 50 {
			if got := rules.check(fields); got != c.want {
				t.Fatalf("%s: got %q, want %q", c.name, got, c.want)
			}
		}
	}
}

func TestItemsOfAnArray(t *testing.T) {
	one := func() *Rule { return &Rule{MaxItems: new(1)} }
	optional := func() *Rule { return &Rule{MaxItems: new(1), Optional: true} }
	free := func() *Rule { return &Rule{Optional: true} }
	for _, c := range []struct {
		name  string
		rules Rules
		body  string
		want  string
	}{
		{"one", Rules{"to[]": one()}, `{"to":["a"]}`, ""},
		{"two", Rules{"to[]": one()}, `{"to":["a","b"]}`, "to[]"},
		{"two alike", Rules{"to[]": one()}, `{"to":["a","a"]}`, "to[]"},
		{"two empty ones", Rules{"to[]": one()}, `{"to":[null,{}]}`, "to[]"},
		{"a limit of two", Rules{"to[]": {MaxItems: new(2)}}, `{"to":["a","b"]}`, ""},
		{"three over a limit of two", Rules{"to[]": {MaxItems: new(2)}}, `{"to":["a","b","c"]}`, "to[]"},
		{"none is not opened by the limit", Rules{"to[]": optional()}, `{"to":[]}`, "to"},
		{"none where the array may be empty", Rules{"to": {EmptyArray: true, Optional: true}, "to[]": optional()}, `{"to":[]}`, ""},
		{"one where the array may be empty", Rules{"to": {EmptyArray: true, Optional: true}, "to[]": optional()}, `{"to":["a"]}`, ""},
		{"no array", Rules{"to[]": optional(), "note": free()}, `{"note":"x"}`, ""},
		{"the body is the array, one", Rules{"[].code": one()}, `[{"code":"a"}]`, ""},
		{"the body is the array, two", Rules{"[].code": one()}, `[{"code":"a"},{"code":"b"}]`, "[]"},
		{"the second item lacks the field with the limit", Rules{"[].code": free(), "[].note": optional()}, `[{"code":"a","note":"x"},{"code":"b"}]`, "[]"},
		{"a field under the item", Rules{"[].buyer.name": one()}, `[{"buyer":{"name":"a"}},{"buyer":{"name":"b"}}]`, "[]"},
		{"a subtree", Rules{"lines[].**": one()}, `{"lines":[{"a":1},{"b":{"c":2}}]}`, "lines[]"},
		{"the inner array alone is limited", Rules{"lines[].tags[]": one()}, `{"lines":[{"tags":["x"]},{"tags":["y"]}]}`, ""},
		{"the inner array of the second item", Rules{"lines[].tags[]": one()}, `{"lines":[{"tags":["x"]},{"tags":["y","z"]}]}`, "lines[].tags[]"},
		{"the outer array alone is limited", Rules{"lines[].sku": one(), "lines[].tags[]": free()}, `{"lines":[{"sku":"a","tags":["x","y"]}]}`, ""},
		{"an array of arrays", Rules{"rows[][]": one()}, `{"rows":[["a"],["b"]]}`, ""},
		{"an array of arrays, two in one", Rules{"rows[][]": one()}, `{"rows":[["a"],["b","c"]]}`, "rows[][]"},
		{"another array", Rules{"to[]": one(), "cc[]": free()}, `{"to":["a"],"cc":["b","c"]}`, ""},
		{"other letters under a wider rule", Rules{"x.**": free(), "x.to[].code": optional()}, `{"x":{"To":[{"o":1},{"o":2}]}}`, "x.to[]"},
		{"one item in other letters under a wider rule", Rules{"x.**": free(), "x.to[].code": optional()}, `{"x":{"To":[{"o":1}]}}`, ""},
		{"a letter with two lower-case forms", Rules{"x.**": free(), "x.items[].code": optional()}, `{"x":{"item\u017f":[{"o":1},{"o":2}]}}`, "x.items[]"},
		{"other letters above an inner array", Rules{"[].**": free(), "[].tags[].id": optional()}, `[{"Tags":[{"o":1},{"o":2}]}]`, "[].tags[]"},
		{"the stricter of two limits", Rules{"[].a": {MaxItems: new(3)}, "[].b": one()}, `[{"a":1,"b":1},{"a":2,"b":2}]`, "[]"},
	} {
		if err := c.rules.prepare(); err != nil {
			t.Fatal(err)
		}
		fields, err := FlattenJSON([]byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		for range 50 {
			if got := c.rules.check(fields); got != c.want {
				t.Fatalf("%s: got %q, want %q", c.name, got, c.want)
			}
		}
	}
}

// A wider rule does not open the array that a narrower one wants empty. A rule for its elements does.
func TestEmptyArrayUnderAWiderRule(t *testing.T) {
	for _, c := range []struct{ body, more, want string }{
		{`{"order":{"items":[],"note":"x"}}`, "", ""},
		{`{"order":{"note":"x"}}`, "", ""},
		{`{"order":{"items":[1]}}`, "", "order.items[]"},
		{`{"order":{"items":[[]]}}`, "", "order.items[]"},
		{`{"order":{"items":[{"sku":"a"}]}}`, "", "order.items[].sku"},
		{`{"order":{"items":{"sku":"a"}}}`, "", "order.items.sku"},
		{`{"order":{"Items":[1]}}`, "", "order.Items[]"},
		{`{"order":{"items":[1]}}`, "order.items.**", "order.items[]"},
		{`{"order":{"items":[{"sku":"a"}]}}`, "order.items[].sku", ""},
		{`{"order":{"items":[{"sku":"a"}]}}`, "order.items[].**", ""},
	} {
		rules := Rules{"order.**": {}, "order.items": {EmptyArray: true, Optional: true}}
		if c.more != "" {
			rules[c.more] = &Rule{Optional: true}
		}
		if err := rules.prepare(); err != nil {
			t.Fatal(err)
		}
		fields, err := FlattenJSON([]byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		for range 50 {
			if got := rules.check(fields); got != c.want {
				t.Fatalf("%s with %q: got %q, want %q", c.body, c.more, got, c.want)
			}
		}
	}
}

func TestOriginHasOneSpelling(t *testing.T) {
	for origin, want := range map[string]bool{
		"https://shop.example.com":        true,
		"https://shop.example.com:8443":   true,
		"https://192.0.2.1":               true,
		"https://[2001:db8::1]:8443":      true,
		"https://shop.example.com:443":    false,
		"https://shop.example.com:0443":   false,
		"https://shop.example.com:":       false,
		"https://shop.example.com.":       false,
		"https://Shop.example.com":        false,
		"https://sh\u00f6p.example.com":   false,
		"https://[2001:db8:0::1]":         false,
		"https://[2001:DB8::1]":           false,
		"https://[::ffff:192.0.2.1]":      false,
		"https://192.0.513":               false,
		"https://0xc0.0.2.0x1":            false,
		"https://user@shop.example.com":   false,
		"https://shop.example.com/orders": false,
	} {
		if _, err := ParseOrigin(origin); (err == nil) != want {
			t.Errorf("%s: %v", origin, err)
		}
	}
}
