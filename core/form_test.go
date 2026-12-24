package core

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const formType = "application/x-www-form-urlencoded"

func TestFormBody(t *testing.T) {
	doc, err := FormBody{}.Read(formType+";charset=UTF-8", []byte("Url=https%3A%2F%2Fshop.example.com%2Fa%3Fb%3D1&Text=two+words%0D%0Aand+a+line&To%5B%5D=1&To[]=2&Empty="))
	want := []Field{{Path: "Url", Value: "https://shop.example.com/a?b=1"}, {Path: "Text", Value: "two words\r\nand a line"}, {Path: "To[]", Value: "1"}, {Path: "To[]", Value: "2"}, {Path: "Empty"}}
	if err != nil || !reflect.DeepEqual(doc.Fields, want) {
		t.Fatalf("got %+v %v", doc, err)
	}
	for name, bad := range map[string][2]string{
		"another type":           {"application/json", "a=1"},
		"another charset":        {formType + "; charset=iso-8859-2", "a=1"},
		"nothing":                {formType, ""},
		"no value":               {formType, "a"},
		"no name":                {formType, "=1"},
		"an empty pair":          {formType, "a=1&"},
		"a semicolon":            {formType, "a=1;b=2"},
		"a line end":             {formType, "a=1\n"},
		"a space":                {formType, "a=1 2"},
		"bytes that need escape": {formType, "a=\u00e1"},
		"a broken escape":        {formType, "a=%4"},
		"not UTF-8":              {formType, "a=%ff"},
		"a zero":                 {formType, "a=1%00"},
		"an escaped name":        {formType, "a%20b=1"},
		"names by case":          {formType, "Url=1&url=2"},
		"too many":               {formType, strings.Repeat("a=1&", maxFormFields) + "a=1"},
	} {
		if doc, err := (FormBody{}).Read(bad[0], []byte(bad[1])); err == nil {
			t.Errorf("%s: read as %+v", name, doc)
		}
	}
}

const multipartHead = "multipart/form-data; boundary="

func part(headers, content string) string {
	return "--b1\r\n" + headers + "\r\n\r\n" + content + "\r\n"
}

func TestMultipartBody(t *testing.T) {
	note := part(`Content-Disposition: form-data; name="note"`, "a line\r\nand -- another\n")
	file := part("Content-Disposition: form-data; name=\"file\"; filename=\"Účet 7%.pdf\"\r\nContent-Type: application/PDF", "%PDF\x00\xff\r\n\r\n--b")
	want := []Field{{Path: "note", Value: "a line\r\nand -- another\n"}, {Path: "file.filename", Value: "Účet 7%.pdf"}, {Path: "file.type", Value: "application/pdf"}, {Path: "file.size", Value: "13"}}
	for _, end := range []string{"--b1--", "--b1--\r\n"} {
		for _, kind := range []string{multipartHead + "b1", multipartHead + `"b1"`} {
			doc, err := MultipartBody{}.Read(kind, []byte(note+file+end))
			if err != nil || !reflect.DeepEqual(doc.Fields, want) {
				t.Fatalf("got %+v %v", doc, err)
			}
		}
	}
	const end = "--b1--"
	const isFile = `Content-Disposition: form-data; name="file"; filename="a.pdf"`
	const typed = "\r\nContent-Type: application/pdf"
	for name, body := range map[string]string{
		"no part":                      end,
		"nothing":                      "",
		"no end":                       note,
		"text before":                  "x\r\n" + note + end,
		"a line before":                "\r\n" + note + end,
		"text after":                   note + end + "x",
		"a second end":                 note + end + "\r\n" + end,
		"plain line ends":              strings.ReplaceAll(note+end, "\r\n", "\n"),
		"a delimiter in the content":   part(isFile+typed, "x--b1\r\ny") + end,
		"a padded delimiter":           strings.Replace(note, "--b1", "--b1 ", 1) + end,
		"a longer delimiter":           part(isFile+typed, "x\r\n--b12\r\n") + end,
		"a line-feed delimiter":        part(isFile+typed, "x\n--b1\r\ny") + end,
		"no name":                      part("Content-Disposition: form-data", "x") + end,
		"no disposition":               part("Content-Type: text/plain", "x") + end,
		"an unquoted name":             part("Content-Disposition: form-data; name=note", "x") + end,
		"two names":                    part(`Content-Disposition: form-data; name="a"; name="b"`, "x") + end,
		"two dispositions":             part("Content-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"", "x") + end,
		"a folded header":              part("Content-Disposition: form-data;\r\n name=\"a\"", "x") + end,
		"an encoding":                  part("Content-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64", "eA==") + end,
		"a second file name":           part(isFile+`; filename*=UTF-8''b.exe`+typed, "x") + end,
		"a quote in the file name":     part(`Content-Disposition: form-data; name="file"; filename="a\".pdf"`+typed, "x") + end,
		"an escaped quote":             part(`Content-Disposition: form-data; name="file"; filename="a%22.pdf"`+typed, "x") + end,
		"a path in the file name":      part(`Content-Disposition: form-data; name="file"; filename="../a.pdf"`+typed, "x") + end,
		"a semicolon in the file name": part(`Content-Disposition: form-data; name="file"; filename="a; name=public;.pdf"`+typed, "x") + end,
		"an entity in the file name":   part(`Content-Disposition: form-data; name="file"; filename="..&#0047;a.pdf"`+typed, "x") + end,
		"a file name of dots":          part(`Content-Disposition: form-data; name="file"; filename=".."`+typed, "x") + end,
		"an empty file name":           part(`Content-Disposition: form-data; name="file"; filename=""`+typed, "x") + end,
		"a file without a type":        part(isFile, "x") + end,
		"a file of another charset":    part(isFile+"\r\nContent-Type: text/plain; charset=utf-16", "x") + end,
		"a value called like a file's": part(`Content-Disposition: form-data; name="file.size"`, "1") + end,
		"a value of another type":      part("Content-Disposition: form-data; name=\"a\"\r\nContent-Type: application/json", "{}") + end,
		"a value with a type":          part("Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain", "x") + end,
		"a value that is not text":     part(`Content-Disposition: form-data; name="a"`, "\xff") + end,
		"names by case":                part(`Content-Disposition: form-data; name="a"`, "x") + part(`Content-Disposition: form-data; name="A"`, "x") + end,
		"too many":                     strings.Repeat(note, maxFormFields+1) + end,
	} {
		if doc, err := (MultipartBody{}).Read(multipartHead+"b1", []byte(body)); err == nil {
			t.Errorf("%s: read as %+v", name, doc)
		}
	}
	for _, kind := range []string{"", "multipart/form-data", "multipart/mixed; boundary=b1", multipartHead + `"b1`, multipartHead + "b1; boundary=b2", multipartHead + "b1; charset=utf-8", "multipart/form-data; boundary*=utf-8''b1", "multipart/form-data; boundary*0=b1", multipartHead + "b1 "} {
		if _, err := (MultipartBody{}).Read(kind, []byte(note+end)); err == nil {
			t.Errorf("the type %q was accepted", kind)
		}
	}
	if _, err := (MultipartBody{}).Read(multipartHead+"b1", []byte(strings.Repeat(note, maxFormFields)+end)); err != nil {
		t.Error(err)
	}
}

// An accepted form has the fields that Go's own reader sees.
func FuzzFormBody(f *testing.F) {
	for _, s := range []string{"a=1&b=2", "a=%0A+x", "a[]=1&a[]=2", "a=1&A=2", "a", "a=1;b=2"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		doc, err := FormBody{}.Read(formType, []byte(raw))
		if err != nil {
			return
		}
		values, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatalf("Go refuses %q: %v", raw, err)
		}
		got := url.Values{}
		for _, field := range doc.Fields {
			got.Add(field.Path, field.Value)
		}
		if !reflect.DeepEqual(got, values) {
			t.Fatalf("%q: we read %v, Go %v", raw, got, values)
		}
	})
}

// An accepted multipart body has the parts that Go's own reader sees.
func FuzzMultipartBody(f *testing.F) {
	f.Add(part(`Content-Disposition: form-data; name="note"`, "x") + "--b1--")
	f.Add(part("Content-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\nContent-Type: application/pdf", "\r\n--b") + "--b1--\r\n")
	f.Add(part(`Content-Disposition: form-data; name="a"`, "x\n--b1\ny") + "--b1 --")
	f.Fuzz(func(t *testing.T, raw string) {
		doc, err := MultipartBody{}.Read(multipartHead+"b1", []byte(raw))
		if err != nil {
			return
		}
		var got []Field
		r := multipart.NewReader(strings.NewReader(raw), "b1")
		for {
			p, err := r.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("Go refuses %q: %v", raw, err)
			}
			content, err := io.ReadAll(p)
			if err != nil {
				t.Fatalf("Go refuses %q: %v", raw, err)
			}
			_, params, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
			if name := params["filename"]; name != "" {
				kind, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
				got = append(got, Field{Path: p.FormName() + ".filename", Value: name}, Field{Path: p.FormName() + ".type", Value: kind}, Field{Path: p.FormName() + ".size", Value: strconv.Itoa(len(content))})
			} else {
				got = append(got, Field{Path: p.FormName(), Value: string(content)})
			}
		}
		if !reflect.DeepEqual(got, doc.Fields) {
			t.Fatalf("%q: we read %+v, Go %+v", raw, doc.Fields, got)
		}
	})
}

// What Go's own writer makes is accepted.
func TestMultipartOfAWriter(t *testing.T) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	if err := w.WriteField("note", "x"); err != nil {
		t.Fatal(err)
	}
	file, err := w.CreateFormFile("file", "a.pdf")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(file, "content")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	doc, err := MultipartBody{}.Read(w.FormDataContentType(), body.Bytes())
	if err != nil || doc.Value("file.type") != "application/octet-stream" || doc.Value("file.size") != "7" || doc.Value("note") != "x" {
		t.Fatalf("%+v %v", doc, err)
	}
}
