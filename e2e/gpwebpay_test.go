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

// gateway answers as the test wants it: "ok", "refused", "failed" (a fault that proves nothing), "silent" or "closed".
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
		fault := func(code string) {
			rw.WriteHeader(500)
			fmt.Fprintf(rw, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring>x</faultstring><detail><o:serviceException %s><t:messageId>%s</t:messageId><t:primaryReturnCode>%s</t:primaryReturnCode><t:secondaryReturnCode>0</t:secondaryReturnCode><t:signature>%s</t:signature></o:serviceException></detail></s:Fault></s:Body></s:Envelope>`,
				ns, message, code, signSHA1(gateway, message, code, "0"))
		}
		rw.Header().Set("Content-Type", "text/xml")
		switch how.Load() {
		case "refused":
			fault("20")
		case "failed":
			fault("1000")
		case "silent":
			<-r.Context().Done()
		case "closed":
			panic(http.ErrAbortHandler)
		default:
			record := map[string]string{"processRefund": "refundRequestResponse", "getPaymentDetail": "paymentDetailResponse"}[q.Operation]
			fmt.Fprintf(rw, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><o:%sResponse %s><o:%s><t:messageId>%s</t:messageId><t:state>11</t:state><t:signature>%s</t:signature></o:%s></o:%sResponse></s:Body></s:Envelope>`,
				q.Operation, ns, record, message, signSHA1(gateway, message, "11"), record, q.Operation)
		}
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
		ID, Day, ReleasedBy string
		Amount              int64
		Held                bool
		About               map[string]string
	}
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

	how.Store("refused")
	refund(2, "300").want(t, 500, "answered", "")
	expect("a signed refusal", 300, 1)
	how.Store("failed")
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
	id := ""
	for _, r := range p.limits().Reservations {
		if r.About["messageId"] == message(4) {
			id = r.ID
		}
	}
	p.fails("403", "viewer", "release", id, "--reason", "x")
	p.ok("operator", "release", id, "--reason", "not at the vendor")
	p.fails("404", "operator", "release", id, "--reason", "again")
	refund(4, "100").want(t, 409, "maybe-sent", "already-sent")
	refund(6, "100").want(t, 200, "answered", "")
	expect("after a release", 1000, 1)
	if audit := p.ok("auditor", "audit"); !strings.Contains(audit, "not at the vendor") || !strings.Contains(audit, "reservation/"+id) {
		t.Fatal(audit)
	}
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
