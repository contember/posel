// Package twilio mints Twilio Voice access tokens, so the API key secret that signs them stays here.
package twilio

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/contember/posel/core"
)

func init() { caddy.RegisterModule(VoiceToken{}) }

const maxLifetime = time.Hour

// VoiceToken answers `{identity, direction}` with a token for one browser client. Who may get which identity is the
// grant's rule on those two fields.
type VoiceToken struct {
	AccountSID     string         `json:"accountSid"`
	KeySID         string         `json:"keySid"`
	KeySecret      string         `json:"keySecret"`
	ApplicationSID string         `json:"applicationSid,omitempty"`
	Region         string         `json:"region,omitempty"`
	Lifetime       caddy.Duration `json:"lifetime"`

	secret *core.Secret
}

func (VoiceToken) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.endpoint.twilio_voice_token", New: func() caddy.Module { return new(VoiceToken) }}
}

func (v *VoiceToken) Provision(ctx caddy.Context) error {
	if v.AccountSID == "" || v.KeySID == "" || v.Lifetime <= 0 || time.Duration(v.Lifetime) > maxLifetime {
		return fmt.Errorf("accountSid, keySid and a lifetime up to %s are required", maxLifetime)
	}
	app, err := core.FromContext(ctx)
	if err != nil {
		return err
	}
	v.secret, err = app.Secrets.Open(v.KeySecret)
	return err
}

func (v *VoiceToken) Cleanup() error {
	if v.secret != nil {
		v.secret.Close()
	}
	return nil
}

func (v *VoiceToken) Serve(w http.ResponseWriter, r *http.Request, d *core.Decision) error {
	if d.Document == nil {
		return core.Refuse("body-missing")
	}
	identity := d.Document.Value("identity")
	voice := map[string]any{}
	switch direction := d.Document.Value("direction"); {
	case identity == "":
		return core.Refuse("field-refused")
	case direction == "incoming":
		voice["incoming"] = map[string]bool{"allow": true}
	case direction == "outgoing" && v.ApplicationSID != "":
		voice["outgoing"] = map[string]string{"application_sid": v.ApplicationSID}
	default:
		return core.Refuse("field-refused")
	}
	secret, _, err := v.secret.Get(r.Context())
	if err != nil {
		return core.FailBeforeSend("credential-unavailable")
	}
	token, expires, err := v.mint(secret, identity, voice, time.Now())
	if err != nil {
		return core.FailBeforeSend("signing")
	}
	if r.Context().Err() != nil {
		return core.FailBeforeSend(core.CutReason(r.Context()))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	return json.NewEncoder(w).Encode(map[string]string{"token": token, "identity": identity, "expiresAt": expires.UTC().Format(time.RFC3339)})
}

func (v *VoiceToken) mint(secret, identity string, voice map[string]any, now time.Time) (string, time.Time, error) {
	if len(secret) < 32 {
		return "", now, errors.New("the key secret is too short for HS256")
	}
	options := (&jose.SignerOptions{}).WithType("JWT").WithContentType("twilio-fpa;v=1")
	if v.Region != "" {
		options.WithHeader("twr", v.Region)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(secret)}, options)
	if err != nil {
		return "", now, err
	}
	expires := now.Add(time.Duration(v.Lifetime))
	token, err := jwt.Signed(signer).Claims(map[string]any{
		"jti": fmt.Sprintf("%s-%d", v.KeySID, now.Unix()), "iss": v.KeySID, "sub": v.AccountSID,
		"iat": now.Unix(), "exp": expires.Unix(),
		"grants": map[string]any{"identity": identity, "voice": voice},
	}).Serialize()
	return token, expires, err
}

var _ core.Endpoint = (*VoiceToken)(nil)
