package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

var awsEnv = []string{"AWS_ACCESS_KEY_ID=local", "AWS_SECRET_ACCESS_KEY=local", "AWS_EC2_METADATA_DISABLED=true"}

func awsProvider(endpoint string) string {
	return "  aws: {module: aws_secrets_manager, region: eu-central-1, endpoint: '" + endpoint + "'}\n"
}

// The AWS Secrets Manager provider against a mock of its JSON protocol: a new version is used without a restart, and
// withdrawn access stops the integration at once.
func TestAWSSecrets(t *testing.T) {
	w := newWorld(t)
	first, second := unique("key"), unique("key")
	w.never(first)
	w.never(second)
	var value atomic.Value
	value.Store(first)
	aws := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var in struct{ SecretId string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		rw.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if r.Header.Get("X-Amz-Target") != "secretsmanager.GetSecretValue" || in.SecretId != "app/prod/api" || value.Load() == "" {
			rw.WriteHeader(400)
			fmt.Fprint(rw, `{"__type":"AccessDeniedException","Message":"no"}`)
			return
		}
		inner := string(must(json.Marshal(map[string]any{"token": value.Load()})))
		_ = json.NewEncoder(rw).Encode(map[string]any{"Name": in.SecretId, "SecretString": inner})
	}))
	t.Cleanup(aws.Close)
	v := w.vendor(apiHost, ok)
	spec := strings.Replace(w.apiSpec(""), "file://api", "aws://app/prod/api#token", 1)
	p := w.start(options{spec: spec, providers: awsProvider(aws.URL), env: awsEnv})
	used := func() string {
		p.get(apiHost, "/v1/1")
		got := v.requests()
		if len(got) == 0 {
			return ""
		}
		return got[len(got)-1].Header.Get("Authorization")
	}
	eventually(t, "the secret is in use", func() bool { return used() == "Bearer "+first })
	value.Store(second)
	eventually(t, "the new version is in use", func() bool { return used() == "Bearer "+second })
	value.Store("")
	eventually(t, "withdrawn access stops the integration", func() bool { return p.get(apiHost, "/v1/1").reason == "credential-unavailable" })
}
