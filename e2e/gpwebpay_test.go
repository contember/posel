package e2e

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/youmark/pkcs8"
)

const cardHost = "cards.example.com"

func (w *world) cardSpec(daily string) string {
	return w.specHead() + `
upstreams:
  cards:
    origin: https://cards.example.com
    auth:
      - module: gpwebpay
        merchants:
          MERCHANT-A: {key: "file://cards#key", passphrase: "file://cards#passphrase"}
          MERCHANT-B: {key: "file://cards#keyB"}
        gatewayCertificate: "file://cards#certificate"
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
` + daily + `  lookup:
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

func rsaKey() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) }

func pkcs8PEM(key *rsa.PrivateKey) string {
	return pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key)))
}

func encrypted(key *rsa.PrivateKey, passphrase string) string {
	return pemOf("ENCRYPTED PRIVATE KEY", must(pkcs8.MarshalPrivateKey(key, []byte(passphrase), nil)))
}

func selfSigned(key *rsa.PrivateKey) string {
	tmpl := &x509.Certificate{SerialNumber: nextSerial(), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: must(x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key))}))
}

// Refund and lookup share one URL. The operation and the amount are read from the XML, judged, and only then signed;
// the gateway's own signature decides whether its answer counts.
func TestGPWebpay(t *testing.T) {
	w := newWorld(t)
	merchant, merchantB, gateway := rsaKey(), rsaKey(), rsaKey()
	passphrase := unique("passphrase")
	w.bundle("cards", map[string]string{"key": encrypted(merchant, passphrase), "keyB": pkcs8PEM(merchantB), "passphrase": passphrase, "certificate": selfSigned(gateway)})
	var tamper atomic.Value
	tamper.Store("")
	v := w.vendor(cardHost, func(rw http.ResponseWriter, r *http.Request) {
		q := readSigned(string(must(io.ReadAll(r.Body))))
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
		key := map[string]*rsa.PrivateKey{"MERCHANT-A": merchant, "MERCHANT-B": merchantB}[q.Values["merchantNumber"]]
		if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA1, digest[:], signature) != nil {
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
	p := w.start(options{spec: w.cardSpec("")})
	send := func(body string) answer {
		return p.call(ask{method: "POST", host: cardHost, uri: "/pay-ws/v1/PaymentService", body: body, header: map[string]string{"Content-Type": "text/xml; charset=utf-8", "Soapaction": `"other"`}})
	}
	const id = "20160108124719317"

	answered := send(refundXML(id, "100000")).want(t, 200, "answered", "")
	fields := fieldsXML("messageId", id, "state", "11", "status", "REFUNDED", "subStatus", "PENDING_REFUND_SETTLEMENT",
		"signature", signSHA1(gateway, id, "11", "REFUNDED", "PENDING_REFUND_SETTLEMENT"))
	if want := envelope("processRefundResponse", "refundRequestResponse", fields); answered.body != want {
		t.Fatalf("the application got\n%s\nwant\n%s", answered.body, want)
	}
	got := v.expect(t, 1)[0]
	if q := readSigned(got.Body); q.Operation != "processRefund" || q.Values["amount"] != "100000" || strings.Join(q.Order, ",") != "messageId,provider,merchantNumber,paymentNumber,amount,signature" {
		t.Fatalf("the gateway read %+v", q)
	}
	// The gateway gets the application's own bytes and the signature as the last field.
	mark := "</v1:refundRequest>"
	signature := signSHA1(merchant, id, "0100", "MERCHANT-A", "1449155676896", "100000")
	if want := strings.Replace(refundXML(id, "100000"), mark, fieldsXML("signature", signature)+mark, 1); got.Body != want {
		t.Fatalf("the gateway got\n%s\nwant\n%s", got.Body, want)
	}
	if got.Header.Get("SOAPAction") != `""` {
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
		"fraction":                refundXML(id, "1.5"),
		"other merchant's refund": strings.Replace(refundXML(id, "1"), "MERCHANT-A", "MERCHANT-B", 1),
		"unknown operation":       strings.ReplaceAll(refundXML(id, "1"), "processRefund", "processCapture"),
		"two amounts":             strings.Replace(refundXML(id, "1"), "</v1:refundRequest>", "<type:amount>999999</type:amount></v1:refundRequest>", 1),
		"amount split by comment": strings.Replace(refundXML(id, "1"), ">1</type:amount>", ">1<!-- -->00000000</type:amount>", 1),
		"separator in a value":    strings.Replace(refundXML(id, "1"), ">1449155676896<", ">1449155676896|999999<", 1),
		"own signature":           strings.Replace(refundXML(id, "1"), "</v1:refundRequest>", "<type:signature>AAAA</type:signature></v1:refundRequest>", 1),
		"doctype":                 strings.Replace(refundXML(id, "&a;"), "<soapenv:Envelope", `<!DOCTYPE x [<!ENTITY a "9">]><soapenv:Envelope`, 1),
		"text between fields":     strings.Replace(refundXML(id, "1"), "<type:amount>", "999<type:amount>", 1),
		"attribute named xmlns":   strings.Replace(refundXML(id, "1"), "<type:amount>", `<type:amount xmlns:q="urn:q" q:xmlns="urn:x">`, 1),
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
	w.bundle("cards", map[string]string{"key": encrypted(rsaKey(), passphrase), "keyB": pkcs8PEM(merchantB), "passphrase": passphrase, "certificate": selfSigned(gateway)})
	eventually(t, "the wrong key is in use", func() bool { return send(refundXML(id, "5")).status == 500 })
	if a := send(refundXML(id, "5")); a.result != "answered" || !strings.Contains(a.body, "<v1:serviceException>"+fieldsXML("messageId", id, "primaryReturnCode", "31")+"<type:secondaryReturnCode>0<") {
		t.Fatalf("got %s", a)
	}
}

const (
	paymentService = "/pay-ws/v1/PaymentService"
	daily          = `    daily: {amount: amount, max: 1000, once: [messageId], by: [merchantNumber], timeZone: Europe/Prague}
`
)

// gateway answers as the test wants it: "ok", "silent", "closed", "fault" with a primary and a secondary code, or a
// success that must not be believed: "other-key", "unknown-field" and "separator".
func (w *world) gateway() (*vendor, *atomic.Value) {
	merchant, gateway := rsaKey(), rsaKey()
	passphrase := unique("passphrase")
	w.bundle("cards", map[string]string{"key": encrypted(merchant, passphrase), "keyB": pkcs8PEM(merchant), "passphrase": passphrase, "certificate": selfSigned(gateway)})
	how := &atomic.Value{}
	how.Store("ok")
	ns := `xmlns:o="http://gpe.cz/pay/pay-ws/proc/v1" xmlns:t="http://gpe.cz/pay/pay-ws/proc/v1/type"`
	return w.vendor(cardHost, func(rw http.ResponseWriter, r *http.Request) {
		q := readSigned(string(must(io.ReadAll(r.Body))))
		message := q.Values["messageId"]
		fault := func(status int, code, secondary string) {
			rw.WriteHeader(status)
			fmt.Fprintf(rw, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring>x</faultstring><detail><o:serviceException %s><t:messageId>%s</t:messageId><t:primaryReturnCode>%s</t:primaryReturnCode><t:secondaryReturnCode>%s</t:secondaryReturnCode><t:signature>%s</t:signature></o:serviceException></detail></s:Fault></s:Body></s:Envelope>`,
				ns, message, code, secondary, signSHA1(gateway, message, code, secondary))
		}
		rw.Header().Set("Content-Type", "text/xml")
		signer, state, extra := gateway, "11", ""
		way := strings.Fields(how.Load().(string))
		switch way[0] {
		case "fault":
			fault(500, way[1], way[2])
			return
		case "fault-as-400":
			fault(400, way[1], way[2])
			return
		case "silent":
			<-r.Context().Done()
			return
		case "closed":
			panic(http.ErrAbortHandler)
		case "other-key":
			signer = merchant
		case "unknown-field":
			extra = "<t:note>x</t:note>"
		case "separator":
			state = "11|REFUNDED"
		}
		record := map[string]string{"processRefund": "refundRequestResponse", "getPaymentDetail": "paymentDetailResponse"}[q.Operation]
		fmt.Fprintf(rw, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><o:%sResponse %s><o:%s><t:messageId>%s</t:messageId><t:state>%s</t:state>%s<t:signature>%s</t:signature></o:%s></o:%sResponse></s:Body></s:Envelope>`,
			q.Operation, ns, record, message, state, extra, signSHA1(signer, message, state), record, q.Operation)
	}), how
}

func message(n int) string { return fmt.Sprintf("20160108124719%06d", n) }

func (p *posel) soap(body string) answer {
	return p.call(ask{method: "POST", host: cardHost, uri: paymentService, body: body, header: map[string]string{"Content-Type": "text/xml"}})
}

func lookupXML(id string) string {
	return envelope("getPaymentDetail", "paymentDetailRequest", fieldsXML("messageId", id, "provider", "0100", "merchantNumber", "MERCHANT-A", "paymentNumber", "1449155676896"))
}

type dayLimits struct {
	Totals       map[string]int64
	Reservations []struct {
		ID, Attempt, Day, Outcome, ReleasedBy string
		Amount                                int64
		Held                                  bool
		About                                 map[string]string
	}
}

// find returns the reservation of a message with its attempt, as an operator would copy them.
func (l dayLimits) find(message string) (id, attempt, outcome string) {
	for _, r := range l.Reservations {
		if r.About["messageId"] == message {
			return r.ID, r.Attempt, r.Outcome
		}
	}
	return "", "", ""
}

func (p *posel) limits() (l dayLimits) {
	day := time.Now().In(must(time.LoadLocation("Europe/Prague"))).Format(time.DateOnly)
	if err := json.Unmarshal([]byte(p.ok("viewer", "limits", day)), &l); err != nil {
		p.w.t.Fatal(err)
	}
	return l
}

func (p *posel) total() (sum int64) {
	for _, n := range p.limits().Totals {
		sum += n
	}
	return sum
}

// The day's total: what may have happened keeps its place, only a proof frees it, and one refund goes out once.
func TestDailyLimit(t *testing.T) {
	w := newWorld(t)
	v, how := w.gateway()
	p := w.controller(options{})
	p.apply(w.cardSpec(daily), 0)
	sent := 0
	refund := func(n int, amount string) answer { return p.soap(refundXML(message(n), amount)) }
	expect := func(when string, total int64, requests int) {
		t.Helper()
		sent += requests
		if got := p.total(); got != total {
			t.Errorf("%s: the total is %d, want %d", when, got, total)
		}
		if got := len(v.requests()); got != sent {
			t.Fatalf("%s: the gateway got %d requests, want %d", when, got, sent)
		}
	}

	refund(1, "300").want(t, 200, "answered", "")
	expect("a refund", 300, 1)
	refund(1, "300").want(t, 409, "maybe-sent", "already-sent")
	refund(1, "1").want(t, 409, "maybe-sent", "already-sent")
	expect("the same refund again", 300, 0)

	how.Store("fault 20 0")
	refund(2, "300").want(t, 500, "answered", "")
	expect("a signed refusal", 300, 1)
	how.Store("fault 1000 0")
	refund(3, "100").want(t, 500, "answered", "")
	expect("a fault that proves nothing", 400, 1)
	how.Store("closed")
	refund(4, "100").want(t, 504, "maybe-sent", "connection")
	expect("no answer", 500, 1)
	refund(4, "100").want(t, 409, "maybe-sent", "already-sent")
	expect("no answer, again", 500, 0)

	how.Store("ok")
	refund(2, "300").want(t, 200, "answered", "")
	expect("a refused refund again", 800, 1)
	refund(5, "201").want(t, 403, "refused", "daily-limit")
	refund(5, "200").want(t, 200, "answered", "")
	expect("up to the limit", 1000, 1)
	refund(6, "1").want(t, 403, "refused", "daily-limit")
	p.soap(lookupXML(message(7))).want(t, 200, "answered", "")
	expect("a lookup over the limit", 1000, 1)

	// Neither a new revision, a new name nor a restart starts the total anew.
	renamed := strings.Replace(w.cardSpec(daily), "  refund:", "  give-back:", 1)
	p.apply(renamed, 1)
	refund(6, "1").want(t, 403, "refused", "daily-limit")
	p.stop()
	p = w.controller(options{addr: p.addr, manage: p.manage})
	refund(6, "1").want(t, 403, "refused", "daily-limit")
	refund(4, "100").want(t, 409, "maybe-sent", "already-sent")
	expect("after a restart", 1000, 0)

	// An operator who saw at the vendor that the refund did not happen frees its amount.
	id, attempt, _ := p.limits().find(message(4))
	p.fails("403", "viewer", "release", id, attempt, "--reason", "x")
	p.fails("409", "operator", "release", id, "another", "--reason", "x")
	p.fails("404", "operator", "release", "nothing", attempt, "--reason", "x")
	p.ok("operator", "release", id, attempt, "--reason", "not at the vendor")
	p.fails("409", "operator", "release", id, attempt, "--reason", "again")
	refund(4, "100").want(t, 409, "maybe-sent", "already-sent")
	refund(6, "100").want(t, 200, "answered", "")
	expect("after a release", 1000, 1)
	audit := p.ok("auditor", "audit")
	for _, want := range []string{"not at the vendor", "reservation/" + id + "/" + attempt, `"conflict"`, `"unknown"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("%s is not in the audit: %s", want, audit)
		}
	}
}

// Only a refusal the gateway signed gives the amount back and is called one. Everything else stays in the total.
func TestWhatFreesTheAmount(t *testing.T) {
	w := newWorld(t)
	_, how := w.gateway()
	p := w.controller(options{})
	p.apply(strings.Replace(w.cardSpec(daily), "origin: https://cards.example.com\n", "origin: https://cards.example.com\n    answerTimeout: 3s\n    refusals: [400]\n", 1), 0)
	n, total := 0, int64(0)
	try := func(way string, status int, result, reason, outcome string) answer {
		t.Helper()
		n++
		how.Store(way)
		a := p.soap(refundXML(message(n), "10")).want(t, status, result, reason)
		if outcome != "not-done" {
			total += 10
		}
		if _, _, got := p.limits().find(message(n)); got != outcome || p.total() != total {
			t.Errorf("%s: outcome %q and total %d, want %q and %d", way, got, p.total(), outcome, total)
		}
		return a
	}
	for _, code := range []string{"1", "2", "3", "4", "5", "6", "7", "11", "15", "18", "20", "25", "31"} {
		if a := try("fault "+code+" 0", 500, "answered", "", "not-done"); !strings.Contains(a.body, "<faultstring>refused by the gateway<") {
			t.Errorf("%s: %s", code, a)
		}
	}
	for _, code := range []string{"80 0", "1000 0", "26 0", "250 0", "8 0", "200 0", "20 x"} {
		a := try("fault "+code, 500, "answered", "", "unknown")
		if strings.Contains(a.body, "refused") || !strings.Contains(a.body, "<type:primaryReturnCode>"+strings.Fields(code)[0]+"<") {
			t.Errorf("%s: %s", code, a)
		}
	}
	// The status is not signed, so it adds nothing to what the signed code says.
	for _, code := range []string{"80 0", "1000 0"} {
		try("fault-as-400 "+code, 400, "answered", "", "unknown")
		p.soap(refundXML(message(n), "10")).want(t, 409, "maybe-sent", "already-sent")
	}
	try("fault-as-400 20 0", 400, "answered", "", "not-done")
	for _, way := range []string{"other-key", "unknown-field", "separator"} {
		try(way, 504, "maybe-sent", "answer-unverified", "unknown")
	}
	try("closed", 504, "maybe-sent", "connection", "unknown")
	try("silent", 504, "maybe-sent", "timeout", "unknown")
	try("ok", 200, "answered", "", "done")
}

// An operator releases what they looked up: not a refund that succeeded, that still runs, or that came later.
func TestReleaseOfOneAttempt(t *testing.T) {
	w := newWorld(t)
	v, how := w.gateway()
	p := w.controller(options{})
	p.apply(w.cardSpec(daily), 0)
	how.Store("fault 1000 0")
	p.soap(refundXML(message(1), "100")).want(t, 500, "answered", "")
	how.Store("fault 20 0")
	p.soap(refundXML(message(2), "900")).want(t, 500, "answered", "")
	id, first, _ := p.limits().find(message(2))
	how.Store("ok")
	p.soap(refundXML(message(2), "900")).want(t, 200, "answered", "")
	_, second, _ := p.limits().find(message(2))
	p.fails("no longer holds", "operator", "release", id, first, "--reason", "it was refused")
	p.fails("confirmed", "operator", "release", id, second, "--reason", "x")

	id, attempt, _ := p.limits().find(message(1))
	p.ok("operator", "release", id, attempt, "--reason", "not at the vendor")
	how.Store("silent")
	running := make(chan answer, 1)
	go func() { running <- p.soap(refundXML(message(3), "100")) }()
	eventually(t, "the refund is at the gateway", func() bool { return len(v.requests()) == 4 })
	id, attempt, _ = p.limits().find(message(3))
	p.fails("may still be running", "operator", "release", id, attempt, "--reason", "x")
	p.ok("operator", "pause", "--grant", "refund", "--reason", "incident")
	(<-running).want(t, 504, "maybe-sent", "suspended")
	if p.total() != 1000 {
		t.Errorf("total %d", p.total())
	}
	p.ok("operator", "release", id, attempt, "--reason", "not at the vendor")
}

// Without the gateway's certificate no answer could be believed, so nothing goes out. During a change both are good.
func TestGatewayCertificate(t *testing.T) {
	w := newWorld(t)
	merchant, before, after := rsaKey(), rsaKey(), rsaKey()
	key := func(certificate string) {
		w.bundle("cards", map[string]string{"key": pkcs8PEM(merchant), "keyB": pkcs8PEM(merchant), "passphrase": unique("passphrase"), "certificate": certificate})
	}
	key("nonsense")
	signer := &atomic.Pointer[rsa.PrivateKey]{}
	v := w.vendor(cardHost, func(rw http.ResponseWriter, r *http.Request) {
		id := readSigned(string(must(io.ReadAll(r.Body)))).Values["messageId"]
		rw.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(rw, envelope("processRefundResponse", "refundRequestResponse", fieldsXML("messageId", id, "state", "11", "signature", signSHA1(signer.Load(), id, "11"))))
	})
	p := w.controller(options{})
	p.apply(strings.Replace(w.cardSpec(daily), `passphrase: "file://cards#passphrase"`, "", 1), 0)
	p.soap(refundXML(message(1), "10")).want(t, 502, "not-sent", "gateway-certificate-invalid")
	key(selfSigned(before) + "damaged\n" + pemOf("CERTIFICATE", []byte("x")))
	p.ok("operator", "refresh", "cards")
	p.soap(refundXML(message(1), "10")).want(t, 502, "not-sent", "gateway-certificate-invalid")
	v.expect(t, 0)
	if p.total() != 0 {
		t.Errorf("total %d", p.total())
	}
	key(selfSigned(before) + selfSigned(after))
	p.ok("operator", "refresh", "cards")
	for n, k := range []*rsa.PrivateKey{before, after} {
		signer.Store(k)
		p.soap(refundXML(message(n+1), "10")).want(t, 200, "answered", "")
	}
	signer.Store(merchant)
	p.soap(refundXML(message(3), "10")).want(t, 504, "maybe-sent", "answer-unverified")
}

// Refunds at the same moment do not pass the limit together, and a call that never left gives its amount back.
func TestDailyLimitUnderPressure(t *testing.T) {
	w := newWorld(t)
	v, _ := w.gateway()
	p := w.controller(options{})
	p.apply(w.cardSpec(daily), 0)
	results := make(chan answer, 30)
	for i := range 30 {
		go func() { results <- p.soap(refundXML(message(i%15), "100")) }()
	}
	count := map[string]int{}
	for range 30 {
		a := <-results
		count[a.result+a.reason]++
	}
	if count["answered"] != 10 || p.total() != 1000 {
		t.Errorf("%v, total %d", count, p.total())
	}
	v.expect(t, 10)

	p.stop()
	w = newWorld(t)
	_, _ = w.gateway()
	w.addresses[cardHost+":443"] = "127.0.0.1:1"
	p = w.controller(options{})
	p.apply(w.cardSpec(daily), 0)
	for range 2 {
		p.soap(refundXML(message(1), "1000")).want(t, 502, "not-sent", "connection")
	}
	if p.total() != 0 {
		t.Errorf("total %d after calls that were not sent", p.total())
	}
}

// A stop of refunds alone holds under another name and leaves lookups open, though both share one address.
func TestSuspensionOfOneOperation(t *testing.T) {
	w := newWorld(t)
	v, how := w.gateway()
	p := w.controller(options{})
	p.apply(w.cardSpec(daily), 0)
	how.Store("silent")
	running := make(chan answer, 1)
	go func() { running <- p.soap(refundXML(message(1), "100")) }()
	eventually(t, "the refund is at the gateway", func() bool { return len(v.requests()) == 1 })
	id := strings.TrimSpace(p.ok("operator", "pause", "--grant", "refund", "--reason", "incident"))
	(<-running).want(t, 504, "maybe-sent", "suspended")
	how.Store("ok")
	p.apply(strings.Replace(w.cardSpec(daily), "  refund:", "  give-back:", 1), 1)
	p.soap(refundXML(message(2), "100")).refused(t, "suspended")
	// The first one may have reached the gateway, and the stop must not hide that.
	p.soap(refundXML(message(1), "100")).want(t, 409, "maybe-sent", "already-sent")
	p.ok("operator", "pause", "--upstream", "cards", "--reason", "incident", "--for", "1s")
	p.soap(refundXML(message(1), "100")).want(t, 409, "maybe-sent", "already-sent")
	eventually(t, "the second stop ends", func() bool { return p.soap(lookupXML(message(3))).status == 200 })
	p.soap(lookupXML(message(3))).want(t, 200, "answered", "")
	p.ok("operator", "resume", id)
	p.soap(refundXML(message(2), "100")).want(t, 200, "answered", "")
	if p.total() != 200 {
		t.Errorf("total %d, the cut refund must stay in it", p.total())
	}
}

// Limits that cannot work are refused with the spec, and so is any without a place for the totals.
func TestDailyLimitIsStrict(t *testing.T) {
	w := newWorld(t)
	w.gateway()
	p := w.controller(options{})
	for name, c := range map[string]struct{ from, to, want string }{
		"no max":            {"max: 1000,", "", "above zero"},
		"no identity":       {"once: [messageId], ", "", "once"},
		"unknown field":     {"amount: amount", "amount: sum", "sum"},
		"unknown time zone": {"Europe/Prague", "Europe/Nowhere", "time zone"},
		"a fraction":        {"max: 1000,", "max: 10.5,", "max"},
	} {
		spec := strings.Replace(w.cardSpec(daily), c.from, c.to, 1)
		if out, err := p.ctl("deployer", "validate", "-f", w.file("bad.yaml", spec)); err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
	p.apply(w.cardSpec(daily), 0)
	plan := p.ok("deployer", "plan", "-f", w.file("wider.yaml", strings.Replace(w.cardSpec(daily), "max: 1000,", "max: 2000,", 1)))
	if !strings.Contains(plan, "daily.max: 1000 → 2000   [widens access]") {
		t.Error(plan)
	}
	o := options{name: "alone", addr: freeAddress(), spec: w.cardSpec(daily)}
	if out, err := exec.Command(program, "check", "--config", w.bootstrap(&o)).CombinedOutput(); err == nil || !strings.Contains(string(out), "needs an instance with management") {
		t.Errorf("%v %s", err, out)
	}
}

// Where no module verifies the answer, only the vendor's success counts as done. No status alone gives an amount back.
func TestOutcomeByStatus(t *testing.T) {
	w := newWorld(t)
	status := &atomic.Int64{}
	w.vendor(cardHost, func(rw http.ResponseWriter, _ *http.Request) { respond(rw, int(status.Load()), `{}`) })
	p := w.controller(options{})
	p.apply(w.specHead()+`
upstreams: {cards: {origin: https://cards.example.com, body: {module: json}}}
grants:
  refund:
    principal: web
    upstream: cards
    method: POST
    path: /refunds
    fields: {messageId: {}, amount: {pattern: '\d+'}}
    daily: {amount: amount, max: 1000, once: [messageId], timeZone: Europe/Prague}
`, 0)
	for n, c := range []struct {
		status  int
		outcome string
	}{{200, "done"}, {201, "done"}, {302, "unknown"}, {400, "unknown"}, {500, "unknown"}} {
		status.Store(int64(c.status))
		p.post(cardHost, "/refunds", fmt.Sprintf(`{"messageId":"%s","amount":10}`, message(n))).want(t, c.status, "answered", "")
		if _, _, got := p.limits().find(message(n)); got != c.outcome || p.total() != int64(10*(n+1)) {
			t.Errorf("%d: %s, total %d", c.status, got, p.total())
		}
	}
}

// The module reads the whole answer as text, so files cannot pass beside it.
func TestSignedAnswersAreNoFiles(t *testing.T) {
	w := newWorld(t)
	good := w.cardSpec("")
	p := w.controller(options{})
	p.ok("deployer", "validate", "-f", w.file("good.yaml", good))
	from := "    body: {module: gpwebpay}\n"
	if !strings.Contains(good, from) {
		t.Fatal("nothing to change")
	}
	bad := w.file("bad.yaml", strings.Replace(good, from, from+"    binaryAnswers: {types: [application/pdf], maxBytes: 10}\n", 1))
	if out, err := p.ctl("deployer", "validate", "-f", bad); err == nil || !strings.Contains(out, "binaryAnswers") {
		t.Errorf("%v %s", err, out)
	}
}
