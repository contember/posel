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
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/youmark/pkcs8"

	"github.com/contember/posel/core"
)

func init() {
	core.Register("body.gpwebpay", func() any { return new(Body) })
	core.Register("auth.gpwebpay", func() any { return new(Signer) })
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

// wholeAmount: the gateway counts in minor units.
var wholeAmount = regexp.MustCompile(`^[0-9]{1,18}$`)

// Body reads the unsigned envelope.
type Body struct{}

func (Body) Operations() []string { return core.SortedKeys(operations) }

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
		if !ok || !plainValue.MatchString(v) || name == "amount" && !wholeAmount.MatchString(v) {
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
	// Merchants are the keys by merchant number: one gateway serves them all under one address.
	Merchants map[string]*Merchant `json:"merchants"`
	// Certificate is the gateway's own, which its answers are verified with. The secret may hold the old and the new one
	// while the gateway changes it.
	Certificate string `json:"gatewayCertificate"`

	certificate *core.Secret
}

// Merchant refers to a private RSA key in PEM (PKCS #8) and, when it is encrypted, to its passphrase.
type Merchant struct {
	Key        string `json:"key"`
	Passphrase string `json:"passphrase,omitempty"`

	secrets []*core.Secret
}

func (s *Signer) Provision(ctx *core.Context) (err error) {
	if len(s.Merchants) == 0 {
		return errors.New("merchants are required")
	}
	for _, number := range core.SortedKeys(s.Merchants) {
		m := s.Merchants[number]
		if m == nil {
			return fmt.Errorf("merchant %s is empty", number)
		}
		refs := []string{m.Key}
		if m.Passphrase != "" {
			refs = append(refs, m.Passphrase)
		}
		for _, ref := range refs {
			h, err := ctx.Secret(ref)
			if err != nil {
				return fmt.Errorf("merchant %s: %w", number, err)
			}
			m.secrets = append(m.secrets, h)
		}
	}
	s.certificate, err = ctx.Secret(s.Certificate)
	return err
}

func (s *Signer) Owns() []string { return []string{"Content-Type", "SOAPAction"} }

func (m *Merchant) privateKey(ctx context.Context) (*rsa.PrivateKey, error) {
	values, _, err := core.GetTogether(ctx, m.secrets...)
	if err != nil {
		return nil, err
	}
	var passphrase []byte
	if len(values) > 1 {
		passphrase = []byte(values[1])
	}
	block, _ := pem.Decode([]byte(values[0]))
	if block == nil {
		return nil, core.FailBeforeSend("signing-key-invalid")
	}
	key, err := pkcs8.ParsePKCS8PrivateKeyRSA(block.Bytes, passphrase)
	if err != nil {
		return nil, core.FailBeforeSend("signing-key-invalid")
	}
	return key, nil
}

func (s *Signer) Apply(ctx context.Context, call *core.Call) error {
	if call.Document == nil || call.Document.Operation == "" {
		return core.Refuse("body-missing")
	}
	merchant := s.Merchants[call.Document.Value("merchantNumber")]
	if merchant == nil {
		return core.Refuse("merchant-unknown")
	}
	// Without it no answer could be believed, and a refund would end as unknown.
	if _, err := s.gatewayKeys(ctx); err != nil {
		return err
	}
	key, err := merchant.privateKey(ctx)
	if err != nil {
		return err
	}
	name := call.Document.Operation
	op := operations[name]
	values := make([]string, len(op.fields))
	var leaves strings.Builder
	for i, f := range op.fields {
		values[i] = call.Document.Value(f)
		leaves.WriteString("<type:" + f + ">" + values[i] + "</type:" + f + ">")
	}
	digest := sha1.Sum([]byte(strings.Join(values, "|")))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA1, digest[:])
	if err != nil {
		return core.FailBeforeSend("signing")
	}
	leaves.WriteString("<type:signature>" + base64.StdEncoding.EncodeToString(signature) + "</type:signature>")
	call.Body = envelope(name, op.request, leaves.String())
	call.Header.Set("Content-Type", "text/xml; charset=utf-8")
	// The specification names no action. The empty one lets the gateway go by the body.
	call.Header.Set("SOAPAction", `""`)
	return nil
}

// refusals are the return codes by which the gateway says that it did not carry a request out: a malformed or missing
// field, an unknown merchant or payment, an amount or a state that does not allow it, no permission, a bad signature.
var refusals = []string{"1", "2", "3", "4", "5", "6", "7", "11", "15", "18", "20", "25", "31"}

// Answer passes on only what the gateway signed for this very message, written anew, so an unsigned part never looks
// like a signed one. Anything else proves nothing about a refund, and the caller learns that the outcome is unknown.
func (s *Signer) Answer(ctx context.Context, call *core.Call, res *http.Response, body []byte) ([]byte, core.Outcome, error) {
	unverified := core.FailAfterSend("answer-unverified")
	keys, err := s.gatewayKeys(ctx)
	if err != nil {
		return nil, core.Unknown, unverified
	}
	content, err := soapBody(body, true)
	if err != nil {
		return nil, core.Unknown, unverified
	}
	name := call.Document.Operation
	op := operations[name]
	record, signed := signedRecord(content, op, name)
	if record == nil {
		return nil, core.Unknown, unverified
	}
	// The composite part of a payment detail is outside the signature.
	record.children = slices.DeleteFunc(record.children, func(e *element) bool { return e.name.Local == "additionalInfoResponse" })
	values, err := record.leaves(nsField)
	if err != nil {
		return nil, core.Unknown, unverified
	}
	signature, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(values["signature"]), ""))
	if err != nil || values["messageId"] != call.Document.Value("messageId") {
		return nil, core.Unknown, unverified
	}
	var list []string
	var leaves strings.Builder
	leaf := func(name, value string) {
		leaves.WriteString("<type:" + name + ">")
		_ = xml.EscapeText(&leaves, []byte(value))
		leaves.WriteString("</type:" + name + ">")
	}
	for _, f := range signed {
		if v, ok := values[f]; ok {
			// The separator inside a value would shift the signed text onto other fields.
			if strings.Contains(v, "|") {
				return nil, core.Unknown, unverified
			}
			list = append(list, v)
			leaf(f, v)
		}
	}
	digest := sha1.Sum([]byte(strings.Join(list, "|")))
	// A field that is neither signed nor the signature is one the specification does not know.
	byGateway := slices.ContainsFunc(keys, func(k *rsa.PublicKey) bool { return rsa.VerifyPKCS1v15(k, crypto.SHA1, digest[:], signature) == nil })
	if len(values) != len(list)+1 || !byGateway {
		return nil, core.Unknown, unverified
	}
	leaf("signature", base64.StdEncoding.EncodeToString(signature))
	res.Header.Set("Content-Type", "text/xml; charset=utf-8")
	if content.name.Local == "Fault" {
		// Whoever reads "refused" sends the refund again, so it must be true.
		outcome, text := core.Unknown, "fault from the gateway, see the return codes"
		if slices.Contains(refusals, values["primaryReturnCode"]) && plainCode.MatchString(values["secondaryReturnCode"]) {
			outcome, text = core.NotDone, "refused by the gateway"
		}
		return soap(`<soapenv:Fault><faultcode>soapenv:Server</faultcode><faultstring>` + text + `</faultstring><detail><v1:serviceException>` +
			leaves.String() + `</v1:serviceException></detail></soapenv:Fault>`), outcome, nil
	}
	return envelope(name+"Response", op.response, leaves.String()), core.Done, nil
}

var plainCode = regexp.MustCompile(`^[0-9]{1,5}$`)

func (s *Signer) gatewayKeys(ctx context.Context) (keys []*rsa.PublicKey, err error) {
	text, _, err := s.certificate.Get(ctx)
	if err != nil {
		return nil, err
	}
	for block, rest := pem.Decode([]byte(text)); block != nil; block, rest = pem.Decode(rest) {
		key, err := publicKey(block)
		if err != nil {
			return nil, core.FailBeforeSend("gateway-certificate-invalid")
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, core.FailBeforeSend("gateway-certificate-invalid")
	}
	return keys, nil
}

func publicKey(block *pem.Block) (*rsa.PublicKey, error) {
	var parsed any
	var err error
	if block.Type == "PUBLIC KEY" {
		parsed, err = x509.ParsePKIXPublicKey(block.Bytes)
	} else {
		var cert *x509.Certificate
		if cert, err = x509.ParseCertificate(block.Bytes); err == nil {
			parsed = cert.PublicKey
		}
	}
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return key, nil
}

func envelope(operation, record, leaves string) []byte {
	return soap(`<v1:` + operation + `><v1:` + record + `>` + leaves + `</v1:` + record + `></v1:` + operation + `>`)
}

// soap has the prefixes and the layout of the specification's examples.
func soap(body string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="` + nsSOAP + `" xmlns:v1="` + nsOperation + `" xmlns:type="` + nsField + `">` +
		`<soapenv:Header/><soapenv:Body>` + body + `</soapenv:Body></soapenv:Envelope>`)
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
				if !attributes && a.Name.Space != "xmlns" && a.Name != (xml.Name{Local: "xmlns"}) {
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
			if e := stack[len(stack)-1]; len(e.children) > 0 && strings.TrimSpace(e.text) != "" {
				return nil, errors.New("text between elements")
			}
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
	_ core.Provisioner  = (*Signer)(nil)
)
