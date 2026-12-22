package e2e

import (
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"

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
