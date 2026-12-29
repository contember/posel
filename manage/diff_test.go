package manage

import (
	"strings"
	"testing"

	"github.com/contember/posel/core"
)

func specWith(t *testing.T, grant string) *core.Spec {
	t.Helper()
	spec, err := core.ParseSpec([]byte(`
apiVersion: posel/v1
trust: {platform: {module: token}}
principals: {web: {identities: [{trust: platform, subject: role-web}]}}
upstreams: {shop: {origin: https://shop.example.com, body: {module: json}}}
grants:
  pay: {principal: web, upstream: shop, method: POST, path: "/pay/{id}", ` + grant + `}
`))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// The plan never calls a change narrower when it lets more through.
func TestPlanMarksWhatWidens(t *testing.T) {
	for _, c := range []struct{ from, to, want string }{
		{"fields: {a: {in: [x], maxLength: 50}}", "fields: {a: {maxLength: 50}}", widens},
		{"fields: {a: {in: [x, y]}}", "fields: {a: {in: [x]}}", narrows},
		{"fields: {a: {in: [x]}}", "fields: {a: {in: [x, y]}}", widens},
		{"fields: {a: {maxLength: 5}}", "fields: {a: {maxLength: 5, in: [x]}}", narrows},
		{"fields: {a: {max: 100}}", "fields: {a: {min: -100, max: 100}}", widens},
		{"fields: {a: {max: 100}}", "fields: {a: {min: 5, max: 100}}", narrows},
		{"fields: {a: {min: -5, max: 100}}", "fields: {a: {max: 100}}", narrows},
		{"fields: {a: {max: 9007199254740995}}", "fields: {a: {max: 9007199254740996}}", widens},
		{"fields: {a: {max: 2}}", "fields: {a: {max: 1}}", narrows},
		{"fields: {a: {min: 1, max: 2}}", "fields: {a: {min: 1}}", widens},
		{"fields: {a: {maxLength: 5}}", "fields: {a: {maxLength: 6}}", widens},
		{"fields: {a: {}}", "fields: {a: {maxLength: 6}}", ""},
		{"fields: {'a[]': {maxItems: 1}}", "fields: {'a[]': {maxItems: 2}}", widens},
		{"fields: {'a[]': {maxItems: 2}}", "fields: {'a[]': {maxItems: 1}}", narrows},
		{"fields: {'a[].b': {max: 1, maxItems: 1}}", "fields: {'a[].b': {max: 1}}", widens},
		{"fields: {'a[].b': {max: 1}}", "fields: {'a[].b': {max: 1, maxItems: 1}}", narrows},
		{"fields: {a: {}}", "fields: {a: {}, b: {maxLength: 6}}", widens},
		{"fields: {a.b: {max: 1}, a: {max: 1}}", "fields: {a.b: {max: 2}, a: {max: 1}}", widens},
		{"fields: {a: {pattern: x}}", "fields: {a: {pattern: y}}", unsure},
		{"fields: {a: {}, b: {}}", "fields: {a: {}}", unsure},
		{"query: {q: {max: 1}}", "query: {q: {max: 2}}", widens},
		{"params: {id: {in: [x]}}", "query: {}", unsure},
		{"auth: [{module: bearer, token: a}]", "auth: [{module: bearer, token: b}]", "credentials change"},
		{"fields: {a: {}, b: {}}", "fields: {a: {emptyArray: true}, b: {}}", ""},
		{"fields: {a: {}, b: {}, n: {}}, daily: {amount: n, max: 9, once: [a, b]}", "fields: {a: {}, b: {}, n: {}}, daily: {amount: n, max: 9, once: [b, a]}", "the total and the memory of sent operations may start anew"},
		{"fields: {a: {}, b: {}, n: {}}, daily: {amount: n, max: 9, once: [n], by: [a, b]}", "fields: {a: {}, b: {}, n: {}}, daily: {amount: n, max: 9, once: [n], by: [b, a]}", "the total and the memory of sent operations may start anew"},
	} {
		out := Diff(specWith(t, c.from), specWith(t, c.to))
		var marks []string
		for _, line := range out {
			if _, mark, ok := strings.Cut(line, "   ["); ok {
				marks = append(marks, strings.TrimSuffix(mark, "]"))
			}
		}
		if len(out) == 0 || c.want != "" && strings.Join(marks, ",") != c.want {
			t.Errorf("%s → %s: want %q\n%s", c.from, c.to, c.want, strings.Join(out, "\n"))
		}
	}
}
