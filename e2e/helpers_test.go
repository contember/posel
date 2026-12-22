package e2e

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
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

// outage makes reading fail without the secret being gone or access to it withdrawn.
func (w *world) outage(secret string) {
	if err := errors.Join(os.Rename(w.path("secrets/"+secret), w.path("kept-"+secret)), os.Mkdir(w.path("secrets/"+secret), 0o700)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) outageEnds(secret string) {
	if err := errors.Join(os.Remove(w.path("secrets/"+secret)), os.Rename(w.path("kept-"+secret), w.path("secrets/"+secret))); err != nil {
		w.t.Fatal(err)
	}
}
