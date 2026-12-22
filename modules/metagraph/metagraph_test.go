package metagraph

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScrubFindsHiddenTokens(t *testing.T) {
	for in, want := range map[string]string{
		"https://graph.example.com/x?access_token=TOKEN&after=c":                                     "https://graph.example.com/x?after=c",
		"https://l.example.com/l.php?u=https://graph.example.com/x?access_token=TOKEN":               "",
		"https://l.example.com/l.php?u=https%3A%2F%2Fgraph.example.com%2Fx%3Faccess%5Ftoken%3DTOKEN": "",
		"https://l.example.com/l.php?u=a%253Faccess%25255Ftoken%253DTOKEN":                           "",
		"https://graph.example.com/x?Access_Token=TOKEN":                                             "",
		`{"access_token":"TOKEN"}`: "",
		"100% plain text":          "100% plain text",
	} {
		got, _ := scrub(map[string]any{"link": in})
		if out, _ := json.Marshal(got); strings.Contains(string(out), "TOKEN") {
			t.Errorf("%s: the token passed in %s", in, out)
		}
		if link := got.(map[string]any)["link"]; link != want {
			t.Errorf("%s: got %q, want %q", in, link, want)
		}
	}
}
