package e2e

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const cardHost = "cards.example.com"

func (w *world) cardSpec() string {
	return w.specHead() + `
upstreams:
  cards:
    origin: https://cards.example.com
    auth: [{module: gpwebpay, key: "file://cards#key", passphrase: "file://cards#passphrase", gatewayCertificate: "file://cards#certificate"}]
    body: {module: gpwebpay}
grants:
  refund:
    principal: web
    upstream: cards
    method: POST
    path: /pay-ws/v1/PaymentService
    operation: processRefund
    fields:
      messageId: {pattern: '[A-Za-z0-9]{16,64}'}
      provider: {in: ["0100"]}
      merchantNumber: {in: ["MERCHANT-A"]}
      paymentNumber: {pattern: '\d{1,15}'}
      amount: {max: 100000, min: 1}
  lookup:
    principal: web
    upstream: cards
    method: POST
    path: /pay-ws/v1/PaymentService
    operation: getPaymentDetail
    fields: {messageId: {}, provider: {in: ["0100"]}, merchantNumber: {in: ["MERCHANT-A", "MERCHANT-B"]}, paymentNumber: {}}
`
}

func envelope(operation, element, fields string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:v1="http://gpe.cz/pay/pay-ws/proc/v1" xmlns:type="http://gpe.cz/pay/pay-ws/proc/v1/type"><soapenv:Header/><soapenv:Body><v1:` +
		operation + `><v1:` + element + `>` + fields + `</v1:` + element + `></v1:` + operation + `></soapenv:Body></soapenv:Envelope>`
}

func fieldsXML(pairs ...string) string {
	var b strings.Builder
	for i := 0; i < len(pairs); i += 2 {
		fmt.Fprintf(&b, "<type:%s>%s</type:%s>", pairs[i], pairs[i+1], pairs[i])
	}
	return b.String()
}

func refundXML(message, amount string) string {
	return envelope("processRefund", "refundRequest", fieldsXML("messageId", message, "provider", "0100", "merchantNumber", "MERCHANT-A", "paymentNumber", "1449155676896", "amount", amount))
}

type signedFields struct {
	Operation string
	Values    map[string]string
	Order     []string
}

// readSigned is the mock's own reading of a request, independent of Posel's code.
func readSigned(body string) signedFields {
	out := signedFields{Values: map[string]string{}}
	dec := xml.NewDecoder(strings.NewReader(body))
	depth := 0
	var name string
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			name = t.Name.Local
			if depth == 3 {
				out.Operation = name
			}
			if depth == 5 {
				out.Order = append(out.Order, name)
			}
		case xml.CharData:
			if depth == 5 {
				out.Values[name] += string(t)
			}
		case xml.EndElement:
			depth--
		}
	}
}

func signSHA1(key *rsa.PrivateKey, values ...string) string {
	digest := sha1.Sum([]byte(strings.Join(values, "|")))
	return base64.StdEncoding.EncodeToString(must(rsa.SignPKCS1v15(nil, key, crypto.SHA1, digest[:])))
}

func selfSigned(key *rsa.PrivateKey) string {
	tmpl := &x509.Certificate{SerialNumber: nextSerial(), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: must(x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key))}))
}

// Refund and lookup share one URL. The operation and the amount are read from the XML, judged, and only then signed;
// the gateway's own signature decides whether its answer counts.
func TestGPWebpay(t *testing.T) {
	w := newWorld(t)
	merchant, gateway := rsaKey(), rsaKey()
	passphrase := unique("passphrase")
	w.bundle("cards", map[string]string{"key": encrypted(pkcs8(merchant), passphrase), "passphrase": passphrase, "certificate": selfSigned(gateway)})
	var tamper atomic.Value
	tamper.Store("")
	v := w.vendor(cardHost, func(rw http.ResponseWriter, r *http.Request) {
		q := readSigned(body(r))
		var values []string
		for _, f := range q.Order {
			if f != "signature" {
				values = append(values, q.Values[f])
			}
		}
		digest := sha1.Sum([]byte(strings.Join(values, "|")))
		signature, _ := base64.StdEncoding.DecodeString(q.Values["signature"])
		rw.Header().Set("Content-Type", "text/xml")
		message := q.Values["messageId"]
		ns := `xmlns:o="http://gpe.cz/pay/pay-ws/proc/v1" xmlns:t="http://gpe.cz/pay/pay-ws/proc/v1/type"`
		if rsa.VerifyPKCS1v15(&merchant.PublicKey, crypto.SHA1, digest[:], signature) != nil {
			rw.WriteHeader(500)
			fmt.Fprintf(rw, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring>bad signature</faultstring><detail><o:serviceException %s><t:messageId>%s</t:messageId><t:primaryReturnCode>31</t:primaryReturnCode><t:secondaryReturnCode>0</t:secondaryReturnCode><t:signature>%s</t:signature></o:serviceException></detail></s:Fault></s:Body></s:Envelope>`,
				ns, message, signSHA1(gateway, message, "31", "0"))
			return
		}
		record := map[string]string{"processRefund": "refundRequestResponse", "getPaymentDetail": "paymentDetailResponse"}[q.Operation]
		signed := signSHA1(gateway, message, "11", "REFUNDED", "PENDING_REFUND_SETTLEMENT")
		if q.Operation == "getPaymentDetail" {
			// As in the example of the WS API specification 1.18, chapter 4.2.2.3; the composite part is not signed.
			fmt.Fprintf(rw, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><o:getPaymentDetailResponse %s xmlns:i="http://gpe.cz/gpwebpay/additionalInfo/response/v1"><o:paymentDetailResponse><t:messageId>%s</t:messageId><t:state>7</t:state><t:status>CAPTURED</t:status><t:paymentAmount>10000</t:paymentAmount><t:refundAmount>0</t:refundAmount><t:paymentTime>2016-01-06 16:14:10</t:paymentTime><t:additionalInfoResponse version="4.0"><i:walletDetails>unsigned</i:walletDetails></t:additionalInfoResponse><t:acsResult>A</t:acsResult><t:signature>%s</t:signature></o:paymentDetailResponse></o:getPaymentDetailResponse></s:Body></s:Envelope>`,
				ns, message, signSHA1(gateway, message, "7", "CAPTURED", "10000", "0", "2016-01-06 16:14:10", "A"))
			return
		}
		state := "11"
		switch tamper.Load() {
		case "state":
			state = "8"
		case "key":
			signed = signSHA1(merchant, message, "11", "REFUNDED", "PENDING_REFUND_SETTLEMENT")
		case "message":
			message = "20160108125158593"
			signed = signSHA1(gateway, message, "11", "REFUNDED", "PENDING_REFUND_SETTLEMENT")
		}
		fmt.Fprintf(rw, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><o:%sResponse %s><o:%s><t:messageId>%s</t:messageId><t:state>%s</t:state><t:status>REFUNDED</t:status><t:subStatus>PENDING_REFUND_SETTLEMENT</t:subStatus><t:signature>%s</t:signature></o:%s></o:%sResponse></s:Body></s:Envelope>`,
			q.Operation, ns, record, message, state, signed, record, q.Operation)
	})
	p := w.start(options{spec: w.cardSpec()})
	send := func(body string) answer {
		return p.call(ask{method: "POST", host: cardHost, uri: "/pay-ws/v1/PaymentService", body: body, header: map[string]string{"Content-Type": "text/xml; charset=utf-8", "Soapaction": `"other"`}})
	}
	const id = "20160108124719317"

	send(refundXML(id, "100000")).want(t, 200, "answered", "")
	got := v.expect(t, 1)[0]
	if q := readSigned(got.Body); q.Operation != "processRefund" || q.Values["amount"] != "100000" || strings.Join(q.Order, ",") != "messageId,provider,merchantNumber,paymentNumber,amount,signature" {
		t.Fatalf("the gateway read %+v", q)
	}
	if got.Header.Get("SOAPAction") != "" {
		t.Fatal("the caller's SOAPAction passed")
	}
	lookup := func(merchant string) string {
		return envelope("getPaymentDetail", "paymentDetailRequest", fieldsXML("messageId", id, "provider", "0100", "merchantNumber", merchant, "paymentNumber", "1449155676896"))
	}
	detail := send(lookup("MERCHANT-B")).want(t, 200, "answered", "")
	if !strings.Contains(detail.body, "refundAmount>0<") || strings.Contains(detail.body, "unsigned") {
		t.Fatalf("got %s", detail)
	}
	v.expect(t, 2)

	for name, body := range map[string]string{
		"over the limit":          refundXML(id, "100001"),
		"zero":                    refundXML(id, "0"),
		"negative":                refundXML(id, "-5"),
		"other merchant's refund": strings.Replace(refundXML(id, "1"), "MERCHANT-A", "MERCHANT-B", 1),
		"unknown operation":       strings.ReplaceAll(refundXML(id, "1"), "processRefund", "processCapture"),
		"two amounts":             strings.Replace(refundXML(id, "1"), "</v1:refundRequest>", "<type:amount>999999</type:amount></v1:refundRequest>", 1),
		"amount split by comment": strings.Replace(refundXML(id, "1"), ">1</type:amount>", ">1<!-- -->00000000</type:amount>", 1),
		"separator in a value":    strings.Replace(refundXML(id, "1"), ">1449155676896<", ">1449155676896|999999<", 1),
		"own signature":           strings.Replace(refundXML(id, "1"), "</v1:refundRequest>", "<type:signature>AAAA</type:signature></v1:refundRequest>", 1),
		"doctype":                 strings.Replace(refundXML(id, "&a;"), "<soapenv:Envelope", `<!DOCTYPE x [<!ENTITY a "9">]><soapenv:Envelope`, 1),
		"second operation":        strings.Replace(refundXML(id, "1"), "</soapenv:Body>", "<v1:processRefund/></soapenv:Body>", 1),
		"field elsewhere":         strings.Replace(refundXML(id, "1"), "<type:amount>1</type:amount>", "<type:x><type:amount>1</type:amount></type:x>", 1),
	} {
		if a := send(body); a.result != "refused" {
			t.Errorf("%s: %s", name, a)
		}
	}
	v.expect(t, 2)

	for _, how := range []string{"state", "key", "message"} {
		tamper.Store(how)
		send(refundXML(id, "5")).want(t, 504, "maybe-sent", "answer-unverified")
	}
	v.expect(t, 5)

	// The gateway's own refusal is signed as well, so it passes as the answer it is.
	tamper.Store("")
	w.bundle("cards", map[string]string{"key": encrypted(pkcs8(rsaKey()), passphrase), "passphrase": passphrase, "certificate": selfSigned(gateway)})
	eventually(t, "the wrong key is in use", func() bool { return send(refundXML(id, "5")).status == 500 })
	if a := send(refundXML(id, "5")); a.result != "answered" || !strings.Contains(a.body, "primaryReturnCode>31<") {
		t.Fatalf("got %s", a)
	}
}
