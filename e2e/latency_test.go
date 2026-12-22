package e2e

import (
	"crypto/tls"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"
)

// The one number about speed: what Posel adds to a call on the same machine. Runs only with POSEL_LATENCY=1, since it
// means something only on cores nobody else uses.
func TestLatency(t *testing.T) {
	if os.Getenv("POSEL_LATENCY") == "" {
		t.Skip("set POSEL_LATENCY=1 on reserved cores")
	}
	w := newWorld(t)
	v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) { respond(rw, 200, `{}`) })
	p := w.start(options{spec: w.apiSpec("")})
	measure := func(c *http.Client, request func() *http.Request) (median, p99 time.Duration) {
		var all []time.Duration
		for i := range 2200 {
			started := time.Now()
			res := must(c.Do(request()))
			res.Body.Close()
			if i >= 200 {
				all = append(all, time.Since(started))
			}
		}
		slices.Sort(all)
		return all[len(all)/2], all[len(all)*99/100]
	}
	direct := v.Client()
	direct.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // only the time matters here
	m, q := measure(direct, func() *http.Request { return must(http.NewRequest("GET", v.URL+"/v1/1", nil)) })
	t.Logf("direct:            median %s, p99 %s", m, q)
	c, token := p.client(nil), "Bearer "+w.identityToken(nil)
	for name, a := range map[string]ask{"read, reused": {method: "GET", uri: "/v1/1"}, "write, new TLS": {method: "POST", uri: "/v1/items", body: `{"a":1}`}} {
		a.host, a.anonymous = apiHost, true
		m, q = measure(c, func() *http.Request {
			r := p.request(a)
			r.Header.Set("Authorization", token)
			return r
		})
		t.Logf("%s: median %s, p99 %s", name, m, q)
	}
}
