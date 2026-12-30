package core

import (
	"strings"
	"testing"
)

const oneGrant = `
apiVersion: posel/v1
trust: {platform: {module: token}}
principals: {web: {identities: [{trust: platform, subject: role-web}]}}
upstreams: {shop: {origin: https://shop.example.com, body: {module: json}, answerTimeout: 60s}}
grants:
  pay:
    {principal: web, upstream: shop, method: POST, path: /pay, RULES}
`

func withRules(rules string) string { return strings.Replace(oneGrant, "RULES", rules, 1) }

// The stored form of a spec allows exactly what the checked one did, and two specs that differ never look the same.
func TestStoredSpecKeepsItsMeaning(t *testing.T) {
	seen := map[string]string{}
	for _, rules := range []string{
		"fields: {a: {max: 9007199254740995}}", "fields: {a: {max: 9007199254740996}}", "fields: {a: {max: 9007199254740994}}",
		"fields: {a: {max: 123456789012345678.123456789}}", "fields: {a: {max: 123456789012345678.123456788}}",
		"fields: {a: {in: [1.0]}}", "fields: {a: {in: [1]}}", `fields: {a: {in: ["1"]}}`, "fields: {a: {in: [9007199254740993]}}",
		"fields: {a: {in: [2020-01-01]}}", "fields: {a: {in: [\"\\x7f\\u0085\\u2028\U0001f600<&>\"]}}", "fields: {a: {in: [true, null-ish]}}",
		"fields: {a: {}}", "fields: {a: {optional: true}}", "fields: {a: {emptyArray: true}}", "query: {q: {max: 9007199254740995}}", "",
	} {
		spec, err := ParseSpec([]byte(withRules(rules)))
		if err != nil {
			t.Errorf("%s: %v", rules, err)
			continue
		}
		again, err := ReadStored(spec.Canonical())
		if err != nil || again.Hash() != spec.Hash() {
			t.Errorf("%s: the stored form differs: %v\n%s", rules, err, spec.Canonical())
			continue
		}
		if other, taken := seen[spec.Hash()]; taken {
			t.Errorf("%s and %s have one hash", rules, other)
		}
		seen[spec.Hash()] = rules
	}
	spec, err := ParseSpec([]byte(withRules("fields: {a: {max: 9007199254740995}, d: {in: [2020-01-01]}}")))
	if err != nil {
		t.Fatal(err)
	}
	again, err := ReadStored(spec.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Spec{spec, again} {
		fields := s.Grants["pay"].Fields
		if !fields["a"].allows(Field{Value: "9007199254740995", Kind: Number}) || fields["a"].allows(Field{Value: "9007199254740996", Kind: Number}) {
			t.Error("the limit moved")
		}
		if !fields["d"].allows(Field{Value: "2020-01-01", Kind: String}) {
			t.Error("a date is not the text it was written as")
		}
	}
	// The layout and the order of keys do not count.
	a, errA := ParseSpec([]byte(withRules("fields: {a: {min: 1, max: 2}}")))
	b, errB := ParseSpec([]byte(withRules("fields: {\n     a: {max:   2,\n     min: 1}}")))
	if errA != nil || errB != nil || a.Hash() != b.Hash() {
		t.Errorf("the layout changes the hash: %v %v", errA, errB)
	}
}

// A limit that is there and says nothing is an error, never "no limit".
func TestEmptyLimitsAreRefused(t *testing.T) {
	for rules, want := range map[string]string{
		"fields: {}": "fields is empty", "fields:": "no value", "fields: {a: }": "no value", "fields: {a: null}": "no value",
		"fields: {a: {in: []}}": "`in` is empty", "fields: {a: {in: }}": "no value", "fields: {a: {max: }}": "no value", "fields: {a: {maxLength: 0}}": "maxLength",
		"fields: {'a[]': {maxItems: 0}}": "maxItems", "fields: {'a[]': {maxItems: -1}}": "maxItems", "fields: {'a[]': {maxItems: }}": "no value",
		"fields: {a: {maxItems: 1}}": "maxItems needs", "fields: {'a.**': {maxItems: 1}}": "maxItems needs",
		"query: {'a[]': {maxItems: 1}}": "JSON body",
		"fields: {a: {maxLength: -1}}":  "maxLength", "query: {a: {in: []}}": "`in` is empty",
		"fields: {a: {max: 0x10}}": "plain decimal", "fields: {a: {max: 1e3}}": "plain decimal", "fields: {a: {max: 1_000}}": "plain decimal",
		"fields: {a: {max: 010}}": "plain decimal", "fields: {a: {max: .inf}}": "plain decimal",
		"fields: {a: &x {max: 1}, b: *x}": "aliases", "fields: {a: {max: 1}, a: {max: 2}}": "already defined", "fields: {1: {}}": "quote it",
		"fields: {a: {emptyArray: true, in: [x]}}": "emptyArray", "fields: {a: {emptyArray: true, maxLength: 1}}": "emptyArray",
	} {
		if _, err := ParseSpec([]byte(withRules(rules))); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", rules, err, want)
		}
	}
	for _, limit := range []string{"maxBody: 0", "maxBody: -1", "answerTimeout: 0s", "answerTimeout: -1s"} {
		doc := strings.Replace(withRules(""), "answerTimeout: 60s", limit, 1)
		if _, err := ParseSpec([]byte(doc)); err == nil || !strings.Contains(err.Error(), "above zero") {
			t.Errorf("%s: %v", limit, err)
		}
	}
	// An empty pattern allows only an empty value.
	spec, err := ParseSpec([]byte(withRules(`fields: {a: {pattern: ""}}`)))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Grants["pay"].Fields["a"].allows(Field{Value: "x", Kind: String}) {
		t.Error("an empty pattern allows anything")
	}
}

// A shared total has one meaning in all its grants, and a misspelled name does not become a second limit.
func TestSharedTotalIsOne(t *testing.T) {
	grants := func(refund, back string) string {
		grant := func(name, daily string) string {
			return "  " + name + `: {principal: web, upstream: shop, method: POST, path: /` + name + `, fields: {id: {}, amount: {}, currency: {}}, daily: {amount: amount, once: [id], ` + daily + "}}\n"
		}
		head, _, _ := strings.Cut(oneGrant, "  pay:")
		return head + grant("refund", refund) + grant("return", back)
	}
	const shared = "max: 10, by: [currency], timeZone: Europe/Prague, total: money-back"
	for back, want := range map[string]string{
		shared:                                 "",
		"max: 20":                              "in no other grant",
		"max: 10, total: moneyb":               "in no other grant",
		"max: 10, total: Money":                "a name is lowercase",
		strings.Replace(shared, "10", "20", 1): "must be the same",
		strings.Replace(shared, "[currency]", "[amount]", 1): "must be the same",
		strings.Replace(shared, "Prague", "London", 1):       "must be the same",
	} {
		if _, err := ParseSpec([]byte(grants(shared, back))); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", back, err, want)
		}
	}
}

// A small body must not take a large amount of memory before a rule has seen it.
func TestFlattenIsBounded(t *testing.T) {
	list := func(n int) string { return "[" + strings.Repeat("0,", n-1) + "0]" }
	for name, body := range map[string]string{
		"long key over many elements": `{"` + strings.Repeat("k", 32_000) + `":` + list(16_000) + `}`,
		"allowed keys, nested":        strings.Repeat(`{"`+strings.Repeat("k", 250)+`":`, 30) + list(9_000) + strings.Repeat("}", 30),
		"many elements":               list(maxJSONLeaves + 1),
	} {
		var err error
		used := testing.Benchmark(func(b *testing.B) {
			for range b.N {
				_, err = FlattenJSON([]byte(body))
			}
		}).AllocedBytesPerOp()
		if err == nil || used > 32<<20 {
			t.Errorf("%s: %v, %d MiB for %d KiB", name, err, used>>20, len(body)>>10)
		}
	}
	if _, err := FlattenJSON([]byte(list(maxJSONLeaves))); err != nil {
		t.Error(err)
	}
	if _, err := FlattenJSON([]byte(`{"amount":1,"Amount":2}`)); err == nil {
		t.Error("two keys that differ only in case were accepted")
	}
}

func TestSecretFields(t *testing.T) {
	for _, c := range []struct{ raw, field, want string }{
		{"key\n", "", "key"}, {"", "", ""}, {"\r\n", "", ""}, {`{"a":"x"}`, "a", "x"}, {`{"a":""}`, "a", ""}, {`{"a":1}`, "a", ""}, {`{}`, "a", ""}, {`x`, "a", ""},
	} {
		got, err := selectField([]byte(c.raw), c.field)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%q#%s: %q %v", c.raw, c.field, got, err)
		}
	}
}
