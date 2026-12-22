// Package metagraph authenticates calls to Meta's Graph API with a system user token, with page tokens derived from
// it, and with the proof that ties a token to the app secret.
package metagraph

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/contember/posel/core"
	"github.com/contember/posel/modules/token"
)

func init() { caddy.RegisterModule(Graph{}) }

// AppSubject makes a call act as the app itself, with `appId|appSecret`, as webhook subscriptions need.
const AppSubject = "app"

// Graph picks the token by the call's subject: none for the system user, a page ID for that page, `app` for the app.
type Graph struct {
	Token     string `json:"token"`
	AppSecret string `json:"appSecret"`
	AppID     string `json:"appId,omitempty"`
	// ObjectTypes says for a grant what its `/{version}/{id}` must be. Every ID looks the same in Graph, so without it
	// a grant to delete a comment would also delete a post. Posel asks Graph for the type before it sends the call.
	// A write under a grant that is not listed is refused.
	ObjectTypes map[string]string `json:"objectTypes,omitempty"`

	app    *core.App
	token  *core.Secret
	secret *core.Secret
}

func (Graph) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.meta_graph", New: func() caddy.Module { return new(Graph) }}
}

func (g *Graph) Provision(ctx caddy.Context) error {
	var err error
	if g.app, err = core.FromContext(ctx); err != nil {
		return err
	}
	if g.token, err = g.app.Secrets.Open(g.Token); err != nil {
		return err
	}
	g.secret, err = g.app.Secrets.Open(g.AppSecret)
	return err
}

func (g *Graph) Cleanup() error {
	for _, s := range []*core.Secret{g.token, g.secret} {
		if s != nil {
			s.Close()
		}
	}
	return nil
}

func (g *Graph) Owns() ([]string, []string) {
	return []string{"Authorization"}, []string{"access_token", "appsecret_proof", "method"}
}

func proof(token, secret string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(token))
	return hex.EncodeToString(m.Sum(nil))
}

func (g *Graph) Apply(ctx context.Context, call *core.Call) error {
	system, _, err := g.token.Get(ctx)
	if err != nil {
		return err
	}
	secret, _, err := g.secret.Get(ctx)
	if err != nil {
		return err
	}
	call.Sensitive(system, secret)
	for _, p := range call.Target.Query {
		if strings.Contains(strings.ToLower(p.Value), "access_token") {
			return core.Refuse("query-refused")
		}
	}
	if len(call.Target.Segments) < 2 {
		return core.Refuse("object-missing")
	}
	version := call.Target.Segments[0]
	use := system
	switch call.Subject {
	case "":
	case AppSubject:
		if g.AppID == "" {
			return core.Refuse("subject-refused")
		}
		use = g.AppID + "|" + secret
	default:
		if use, err = g.pageToken(ctx, call, version, system, secret); err != nil {
			return err
		}
	}
	want, listed := g.ObjectTypes[call.Grant]
	if !listed && call.Method != http.MethodGet {
		return core.Refuse("object-type-undeclared")
	}
	if listed {
		doc, err := g.get(ctx, call, "/"+version+"/"+call.Target.Segments[1], url.Values{"metadata": {"1"}, "fields": {"id"}}, use, secret)
		if err != nil {
			return err
		}
		var metadata struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(doc["metadata"], &metadata) != nil || metadata.Type != want {
			return core.Refuse("object-type-refused")
		}
	}
	call.SetHeader("Authorization", "Bearer "+use, use)
	if call.Subject != AppSubject {
		call.AddQuery("appsecret_proof", proof(use, secret))
	}
	return nil
}

const pageTokenLife = time.Hour

func (g *Graph) tokenKey(call *core.Call, system, secret string) string {
	return core.TokenKey("meta-page", call.Origin(), call.Target.Segments[0], call.Subject, system, secret)
}

// pageToken asks Graph for the page's own token. The caller never sees it.
func (g *Graph) pageToken(ctx context.Context, call *core.Call, version, system, secret string) (string, error) {
	return g.app.Tokens.Get(ctx, g.tokenKey(call, system, secret), func(ctx context.Context) (core.Token, error) {
		doc, err := g.get(ctx, call, "/"+version+"/"+url.PathEscape(call.Subject), url.Values{"fields": {"access_token"}}, system, secret)
		if err != nil {
			return core.Token{}, err
		}
		var value string
		if json.Unmarshal(doc["access_token"], &value) != nil || value == "" {
			return core.Token{}, core.FailBeforeSend("token-answer")
		}
		return core.Token{Value: value, Expires: time.Now().Add(pageTokenLife)}, nil
	})
}

func (g *Graph) get(ctx context.Context, call *core.Call, path string, query url.Values, use, secret string) (map[string]json.RawMessage, error) {
	query.Set("appsecret_proof", proof(use, secret))
	req, err := http.NewRequest(http.MethodGet, call.Origin()+path+"?"+query.Encode(), nil)
	if err != nil {
		return nil, core.FailBeforeSend("internal")
	}
	req.Header.Set("Authorization", "Bearer "+use)
	return token.FetchJSON(ctx, g.app, req)
}

// Rejected forgets the page's token.
func (g *Graph) Rejected(call *core.Call) {
	system, _, err := g.token.Get(context.Background())
	secret, _, err2 := g.secret.Get(context.Background())
	if err == nil && err2 == nil {
		g.app.Tokens.Drop(g.tokenKey(call, system, secret), strings.TrimPrefix(call.Header.Get("Authorization"), "Bearer "))
	}
}

// Answer takes every token out of a JSON answer: `access_token` members, and the parameters Graph puts into the links
// to further pages.
func (g *Graph) Answer(_ *core.Call, _ *http.Response, body []byte) ([]byte, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, core.FailAfterSend("answer-unreadable")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, core.FailAfterSend("answer-unreadable")
	}
	clean, changed := scrub(doc)
	if !changed {
		return body, nil
	}
	return json.Marshal(clean)
}

func scrub(v any) (any, bool) {
	changed := false
	switch v := v.(type) {
	case map[string]any:
		for key, child := range v {
			if namesCredential(key) {
				delete(v, key)
				changed = true
				continue
			}
			c, did := scrub(child)
			v[key], changed = c, changed || did
		}
	case []any:
		for i, child := range v {
			c, did := scrub(child)
			v[i], changed = c, changed || did
		}
	case string:
		if !namesCredential(v) {
			return v, false
		}
		u, err := url.Parse(v)
		if err != nil {
			return "", true
		}
		q := u.Query()
		q.Del("access_token")
		q.Del("appsecret_proof")
		u.RawQuery = q.Encode()
		// Text that is no link, or a link with the token elsewhere, goes as a whole.
		if out := u.String(); u.Host != "" && !namesCredential(out) {
			return out, true
		}
		return "", true
	}
	return v, changed
}

var unescape = strings.NewReplacer("%25", "%", "%5f", "_")

// namesCredential looks through letter case and any depth of URL encoding, as in a link inside a link.
func namesCredential(s string) bool {
	s = strings.ToLower(s)
	for next := unescape.Replace(s); next != s; next = unescape.Replace(s) {
		s = next
	}
	return strings.Contains(s, "access_token") || strings.Contains(s, "appsecret_proof")
}

var (
	_ core.Auth         = (*Graph)(nil)
	_ core.AnswerReader = (*Graph)(nil)
	_ core.Rejectable   = (*Graph)(nil)
)
