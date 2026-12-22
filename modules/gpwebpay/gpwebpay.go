// Package gpwebpay signs requests of the GP webpay WS API (PaymentService) and verifies its answers.
//
// The application sends the SOAP envelope without a signature. The body format reads the operation and its fields, the
// grant judges them, and only then the signer writes a new envelope from exactly those fields. The application's own
// XML never reaches the gateway, so no trick in it can make the signed text differ from the judged one.
package gpwebpay

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"go.step.sm/crypto/pemutil"

	"github.com/contember/posel/core"
)

func init() {
	caddy.RegisterModule(Body{})
	caddy.RegisterModule(Signer{})
}

const (
	nsSOAP      = "http://schemas.xmlsoap.org/soap/envelope/"
	nsOperation = "http://gpe.cz/pay/pay-ws/proc/v1"
	nsField     = "http://gpe.cz/pay/pay-ws/proc/v1/type"
)

// operation lists the request's fields in the order the gateway signs them.
type operation struct {
	request  string
	fields   []string
	response string
	// answer lists the fields the answer's signature covers, in order; an absent optional one is left out.
	answer []string
}

var operations = map[string]operation{
	"processRefund": {
		"refundRequest", []string{"messageId", "provider", "merchantNumber", "paymentNumber", "amount"},
		"refundRequestResponse", []string{"messageId", "state", "status", "subStatus"},
	},
	"getPaymentStatus": {
		"paymentStatusRequest", []string{"messageId", "provider", "merchantNumber", "paymentNumber"},
		"paymentStatusResponse", []string{"messageId", "state", "status", "subStatus"},
	},
	"getPaymentDetail": {
		"paymentDetailRequest", []string{"messageId", "provider", "merchantNumber", "paymentNumber"},
		"paymentDetailResponse", []string{
			"messageId", "state", "status", "subStatus", "paymentMethod", "panMasked", "brandName", "paymentAmount", "approveAmount",
			"captureAmount", "refundAmount", "approveCode", "paymentTime", "approveTime", "lastCaptureTime", "panToken", "panPattern",
			"panExpiry", "acsResult", "dayToCapture", "traceId", "authResponseCode", "authRRN", "paymentAccountReference", "iasId", "payPalId",
		},
	},
}

var faultFields = []string{"messageId", "primaryReturnCode", "secondaryReturnCode"}

// plainValue holds for every field of a request, so writing it into XML needs no escaping and the separator of the
// signed text cannot appear inside a value.
var plainValue = regexp.MustCompile(`^[A-Za-z0-9+/=._-]{1,256}$`)

// Body reads the unsigned envelope.
type Body struct{}

func (Body) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.body.gpwebpay", New: func() caddy.Module { return new(Body) }}
}

func (Body) Read(contentType string, body []byte) (*core.Document, error) {
	if err := core.RequireType(contentType, "text/xml", "application/xml"); err != nil {
		return nil, err
	}
	content, err := soapBody(body, false)
	if err != nil {
		return nil, err
	}
	op, ok := operations[content.name.Local]
	if !ok || content.name.Space != nsOperation || len(content.children) != 1 {
		return nil, errors.New("unknown operation")
	}
	record := content.children[0]
	if record.name != (xml.Name{Space: nsOperation, Local: op.request}) {
		return nil, errors.New("unknown request")
	}
	values, err := record.leaves(nsField)
	if err != nil {
		return nil, err
	}
	doc := &core.Document{Operation: content.name.Local}
	for _, name := range op.fields {
		v, ok := values[name]
		if !ok || !plainValue.MatchString(v) {
			return nil, errors.New("field missing or malformed")
		}
		delete(values, name)
		doc.Fields = append(doc.Fields, core.Field{Path: name, Value: v})
	}
	if len(values) > 0 {
		return nil, errors.New("unexpected field")
	}
	return doc, nil
}

// Signer writes the signed envelope and verifies the answer with the gateway's certificate.
type Signer struct {
	Key         string `json:"key"`
	Passphrase  string `json:"passphrase,omitempty"`
	Certificate string `json:"gatewayCertificate"`

	key, passphrase, certificate *core.Secret
}

func (Signer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.gpwebpay", New: func() caddy.Module { return new(Signer) }}
}

func (s *Signer) Provision(ctx caddy.Context) error {
	app, err := core.FromContext(ctx)
	if err != nil {
		return err
	}
	if s.key, err = app.Secrets.Open(s.Key); err != nil {
		return err
	}
	if s.Passphrase != "" {
		if s.passphrase, err = app.Secrets.Open(s.Passphrase); err != nil {
			return err
		}
	}
	s.certificate, err = app.Secrets.Open(s.Certificate)
	return err
}

func (s *Signer) Cleanup() error {
	for _, h := range []*core.Secret{s.key, s.passphrase, s.certificate} {
		if h != nil {
			h.Close()
		}
	}
	return nil
}

func (s *Signer) Owns() ([]string, []string) { return []string{"Content-Type", "SOAPAction"}, nil }

func (s *Signer) privateKey(ctx context.Context) (*rsa.PrivateKey, error) {
	handles := []*core.Secret{s.key}
	if s.passphrase != nil {
		handles = append(handles, s.passphrase)
	}
	values, _, err := core.GetTogether(ctx, handles...)
	if err != nil {
		return nil, err
	}
	var options []pemutil.Options
	if len(values) > 1 {
		options = append(options, pemutil.WithPassword([]byte(values[1])))
	}
	parsed, err := pemutil.ParseKey([]byte(values[0]), options...)
	if err != nil {
		return nil, core.FailBeforeSend("signing-key-invalid")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, core.FailBeforeSend("signing-key-invalid")
	}
	return key, nil
}

func (s *Signer) Apply(ctx context.Context, call *core.Call) error {
	if call.Document == nil || call.Document.Operation == "" {
		return core.Refuse("body-missing")
	}
	key, err := s.privateKey(ctx)
	if err != nil {
		return err
	}
	name := call.Document.Operation
	op := operations[name]
	values := make([]string, len(op.fields))
	var leaves strings.Builder
	for i, f := range op.fields {
		values[i] = call.Document.Value(f)
		leaves.WriteString("<t:" + f + ">" + values[i] + "</t:" + f + ">")
	}
	digest := sha1.Sum([]byte(strings.Join(values, "|")))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA1, digest[:])
	if err != nil {
		return core.FailBeforeSend("signing")
	}
	leaves.WriteString("<t:signature>" + base64.StdEncoding.EncodeToString(signature) + "</t:signature>")
	call.Body = envelope(name, op.request, leaves.String())
	call.Header.Set("Content-Type", "text/xml; charset=utf-8")
	call.Header.Set("SOAPAction", "")
	return nil
}

// Answer writes the answer anew from what the gateway signed, so an unsigned part never looks like a signed one. It passes on only what the gateway signed for this very message. Anything else proves nothing about the refund,
// so the caller learns that the outcome is unknown.
func (s *Signer) Answer(call *core.Call, res *http.Response, body []byte) ([]byte, error) {
	unverified := core.FailAfterSend("answer-unverified")
	text, _, err := s.certificate.Get(context.Background())
	if err != nil {
		return nil, unverified
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, unverified
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, unverified
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, unverified
	}
	content, err := soapBody(body, true)
	if err != nil {
		return nil, unverified
	}
	op := operations[call.Document.Operation]
	record, signed := signedRecord(content, op, call.Document.Operation)
	if record == nil {
		return nil, unverified
	}
	// The composite parts of a payment detail are outside the signature; they are left out of what the caller gets.
	record.children = slices.DeleteFunc(record.children, func(e *element) bool {
		return e.name.Local == "additionalInfoResponse" || e.name.Local == "simpleValueHolder"
	})
	values, err := record.leaves(nsField)
	if err != nil {
		return nil, unverified
	}
	signature, err := base64.StdEncoding.DecodeString(values["signature"])
	if err != nil || values["messageId"] != call.Document.Value("messageId") {
		return nil, unverified
	}
	var list []string
	var leaves strings.Builder
	leaf := func(name, value string) {
		leaves.WriteString("<t:" + name + ">")
		_ = xml.EscapeText(&leaves, []byte(value))
		leaves.WriteString("</t:" + name + ">")
	}
	for _, f := range signed {
		if v, ok := values[f]; ok {
			if strings.Contains(v, "|") {
				return nil, unverified
			}
			list = append(list, v)
			leaf(f, v)
			delete(values, f)
		}
	}
	leaf("signature", values["signature"])
	delete(values, "signature")
	digest := sha1.Sum([]byte(strings.Join(list, "|")))
	if len(values) > 0 || rsa.VerifyPKCS1v15(key, crypto.SHA1, digest[:], signature) != nil {
		return nil, unverified
	}
	if content.name.Local == "Fault" {
		return []byte(xml.Header + `<s:Envelope xmlns:s="` + nsSOAP + `"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring>refused by the gateway</faultstring><detail><o:serviceException xmlns:o="` +
			nsOperation + `" xmlns:t="` + nsField + `">` + leaves.String() + `</o:serviceException></detail></s:Fault></s:Body></s:Envelope>`), nil
	}
	return envelope(call.Document.Operation+"Response", op.response, leaves.String()), nil
}

func envelope(operation, record, leaves string) []byte {
	return []byte(xml.Header + `<s:Envelope xmlns:s="` + nsSOAP + `" xmlns:o="` + nsOperation + `" xmlns:t="` + nsField + `"><s:Body><o:` + operation + `><o:` + record + `>` +
		leaves + `</o:` + record + `></o:` + operation + `></s:Body></s:Envelope>`)
}

func signedRecord(content *element, op operation, name string) (*element, []string) {
	if content.name == (xml.Name{Space: nsOperation, Local: name + "Response"}) && len(content.children) == 1 &&
		content.children[0].name == (xml.Name{Space: nsOperation, Local: op.response}) {
		return content.children[0], op.answer
	}
	if content.name == (xml.Name{Space: nsSOAP, Local: "Fault"}) {
		for _, c := range content.children {
			if c.name.Local == "detail" && len(c.children) == 1 && c.children[0].name == (xml.Name{Space: nsOperation, Local: "serviceException"}) {
				return c.children[0], faultFields
			}
		}
	}
	return nil, nil
}

type element struct {
	name     xml.Name
	text     string
	children []*element
}

// leaves returns the text of the children, each allowed once and none with children of its own.
func (e *element) leaves(namespace string) (map[string]string, error) {
	out := map[string]string{}
	for _, c := range e.children {
		if _, twice := out[c.name.Local]; twice || c.name.Space != namespace || len(c.children) > 0 {
			return nil, errors.New("unexpected element")
		}
		out[c.name.Local] = c.text
	}
	return out, nil
}

// soapBody parses an envelope and returns the only element of its body.
func soapBody(data []byte, attributes bool) (*element, error) {
	root, err := parseXML(data, attributes)
	if err != nil {
		return nil, err
	}
	if root.name != (xml.Name{Space: nsSOAP, Local: "Envelope"}) || len(root.children) == 0 {
		return nil, errors.New("not a SOAP envelope")
	}
	body := root.children[len(root.children)-1]
	for _, h := range root.children[:len(root.children)-1] {
		if h.name != (xml.Name{Space: nsSOAP, Local: "Header"}) || len(h.children) > 0 || len(root.children) > 2 {
			return nil, errors.New("unexpected header")
		}
	}
	if body.name != (xml.Name{Space: nsSOAP, Local: "Body"}) || len(body.children) != 1 {
		return nil, errors.New("not one operation")
	}
	return body.children[0], nil
}

// parseXML reads elements and text only. A DOCTYPE, a comment, a processing instruction and, unless attributes are
// expected, anything but a namespace declaration among them is an error.
func parseXML(data []byte, attributes bool) (*element, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var stack []*element
	var root *element
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			for _, a := range t.Attr {
				if !attributes && a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
					return nil, errors.New("unexpected attribute")
				}
			}
			e := &element{name: t.Name}
			switch {
			case len(stack) > 0:
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, e)
			case root == nil:
				root = e
			default:
				return nil, errors.New("more than one root")
			}
			if stack = append(stack, e); len(stack) > 16 {
				return nil, errors.New("nested too deeply")
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += string(t)
			} else if len(bytes.TrimSpace(t)) > 0 {
				return nil, errors.New("text outside the root")
			}
		case xml.ProcInst:
			if t.Target != "xml" || root != nil {
				return nil, errors.New("processing instruction")
			}
		default:
			return nil, errors.New("comment or directive")
		}
	}
	if root == nil {
		return nil, errors.New("empty document")
	}
	return root, nil
}

var (
	_ core.BodyFormat   = (*Body)(nil)
	_ core.Auth         = (*Signer)(nil)
	_ core.AnswerReader = (*Signer)(nil)
)
