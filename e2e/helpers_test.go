package e2e

import (
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"os"

	"go.step.sm/crypto/pemutil"
)

type (
	http_ = http.ResponseWriter
	req_  = http.Request
)

func serialOf(l leaf) string {
	block, _ := pem.Decode([]byte(l.cert))
	return must(x509.ParseCertificate(block.Bytes)).SerialNumber.String()
}

// encrypted wraps a PKCS#8 key with a passphrase, as banks deliver it.
func encrypted(key, passphrase string) string {
	parsed := must(pemutil.ParseKey([]byte(key)))
	block := must(pemutil.Serialize(parsed, pemutil.WithPKCS8(true), pemutil.WithPassword([]byte(passphrase))))
	return string(pem.EncodeToMemory(block))
}

func body(r *http.Request) string { return string(must(io.ReadAll(r.Body))) }

func (w *world) remove(secret string) {
	if err := os.Remove(w.path("secrets/" + secret)); err != nil {
		w.t.Fatal(err)
	}
}

// unreadable makes reading fail without the secret being gone.
func (w *world) unreadable(secret string) {
	if err := os.Chmod(w.path("secrets/"+secret), 0); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) readable(secret string) {
	if err := os.Chmod(w.path("secrets/"+secret), 0o600); err != nil {
		w.t.Fatal(err)
	}
}
