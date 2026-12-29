package clientcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func issue(t *testing.T, serial int64) (certificate, key string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

// Two calls read the secret around a change and finish in the other order.
func TestAnOlderPairDoesNotReplaceANewerOne(t *testing.T) {
	oldCertificate, oldKey := issue(t, 1)
	newCertificate, newKey := issue(t, 2)
	c := new(Certificate)
	config := new(tls.Config)
	c.ConfigureTLS(config)
	if _, err := config.GetClientCertificate(nil); err == nil {
		t.Fatal("a certificate before any was read")
	}
	for _, step := range []struct {
		certificate, key string
		version          int
		serial           int64
	}{{oldCertificate, oldKey, 1, 1}, {newCertificate, newKey, 2, 2}, {oldCertificate, oldKey, 1, 2}} {
		if err := c.take(step.certificate, step.key, step.version); err != nil {
			t.Fatal(err)
		}
		pair, err := config.GetClientCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := pair.Leaf.SerialNumber.Int64(); got != step.serial {
			t.Errorf("after version %d the certificate is %d; want %d", step.version, got, step.serial)
		}
	}
}
