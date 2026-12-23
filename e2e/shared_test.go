package e2e

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// line is a way to a server that can be cut and mended.
type line struct {
	net.Listener
	mu    sync.Mutex
	cut   bool
	conns []net.Conn
}

func lineTo(t *testing.T, address string) *line {
	l := &line{Listener: must(net.Listen("tcp", "127.0.0.1:0"))}
	t.Cleanup(func() { l.Close(); l.set(true) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			far, err := net.Dial("tcp", address)
			l.mu.Lock()
			if err != nil || l.cut {
				c.Close()
				if far != nil {
					far.Close()
				}
			} else {
				l.conns = append(l.conns, c, far)
				go func() { _, _ = io.Copy(far, c); far.Close() }()
				go func() { _, _ = io.Copy(c, far); c.Close() }()
			}
			l.mu.Unlock()
		}
	}()
	return l
}

func (l *line) set(cut bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cut = cut; cut {
		for _, c := range l.conns {
			c.Close()
		}
		l.conns = nil
	}
}

func tables() *dynamodb.Client {
	return dynamodb.New(dynamodb.Options{
		Region: "eu-central-1", BaseEndpoint: aws.String(os.Getenv("POSEL_TEST_DYNAMODB")), Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
	})
}

// table makes a table in the local DynamoDB. The state and the environment are for the instances that share it.
func table(t *testing.T) (state string, env []string, way *line) {
	endpoint := os.Getenv("POSEL_TEST_DYNAMODB")
	if endpoint == "" {
		t.Skip("POSEL_TEST_DYNAMODB is not set")
	}
	name := "posel-" + rand.Text()
	db := tables()
	must(db.CreateTable(t.Context(), &dynamodb.CreateTableInput{
		TableName: &name, BillingMode: types.BillingModePayPerRequest,
		AttributeDefinitions: []types.AttributeDefinition{{AttributeName: aws.String("pk"), AttributeType: "S"}, {AttributeName: aws.String("sk"), AttributeType: "S"}},
		KeySchema:            []types.KeySchemaElement{{AttributeName: aws.String("pk"), KeyType: "HASH"}, {AttributeName: aws.String("sk"), KeyType: "RANGE"}},
	}))
	way = lineTo(t, strings.TrimPrefix(endpoint, "http://"))
	state = fmt.Sprintf("{refresh: 200ms, dynamodb: {table: %s, region: eu-central-1, endpoint: 'http://%s'}}", name, way.Addr())
	return state, []string{"AWS_ACCESS_KEY_ID=test", "AWS_SECRET_ACCESS_KEY=test"}, way
}

// Two processes over one table act as one: a stop, a new spec and the day's total hold at both.
func TestInstancesShareState(t *testing.T) {
	w := newWorld(t)
	state, env, way := table(t)
	v, _ := w.gateway()
	a := w.controller(options{name: "a", state: state, env: env})
	b := w.controller(options{name: "b", state: state, env: env})
	a.apply(w.cardSpec(daily), 0)
	eventually(t, "the other one runs the spec", func() bool { return b.soap(lookupXML(message(1))).status == 200 })

	results := make(chan answer, 40)
	for i := range 40 {
		go func() { results <- []*posel{a, b}[i%2].soap(refundXML(message(100+i/2), "100")) }()
	}
	passed := 0
	for range 40 {
		if r := <-results; r.result == "answered" {
			passed++
		} else if r.reason != "already-sent" && r.reason != "daily-limit" {
			t.Errorf("got %s", r)
		}
	}
	if passed != 10 || a.total() != 1000 || b.total() != 1000 {
		t.Fatalf("%d refunds passed, totals %d and %d", passed, a.total(), b.total())
	}

	// Whichever is asked knows of the other and adds up the calls of both: at least 40 refunds and a lookup.
	eventually(t, "both count as one", func() bool {
		ofA, ofB := a.integrations(), b.integrations()
		calls := ofA.of(t, "cards").Calls
		return len(ofA.Instances) == 2 && len(ofB.Instances) == 2 && ofA.Instances[1].Revision == 1 &&
			calls.Answered >= 11 && calls.Answered == ofB.of(t, "cards").Calls.Answered && calls.Answered+calls.Refused+calls.MaybeSent >= 41
	})

	id := strings.TrimSpace(b.ok("operator", "pause", "--upstream", "cards", "--reason", "incident"))
	eventually(t, "the stop holds at the other one", func() bool { return a.soap(lookupXML(message(2))).reason == "suspended" })
	b.soap(lookupXML(message(2))).refused(t, "suspended")
	a.ok("operator", "resume", id)
	eventually(t, "both go on", func() bool {
		return b.soap(lookupXML(message(3))).status == 200 && a.soap(lookupXML(message(3))).status == 200
	})

	// Without the store nothing with a limit is sent; the rest goes on under what is known.
	before := len(v.requests())
	way.set(true)
	a.soap(refundXML(message(200), "1")).want(t, 503, "maybe-sent", "state-unavailable")
	a.soap(lookupXML(message(4))).want(t, 200, "answered", "")
	v.expect(t, before+1)
	eventually(t, "the log says so", func() bool { return strings.Contains(a.log.String(), "the state cannot be read") })
	way.set(false)
	eventually(t, "the log says that it is over", func() bool { return strings.Contains(a.log.String(), "the state can be read again") })
	a.soap(refundXML(message(200), "1")).want(t, 403, "refused", "daily-limit")
}

// An application repeats an operation whose record is damaged, more often than there may be calls without an outcome.
// The other operations go on.
func TestDamagedOperationStopsNoOther(t *testing.T) {
	w := newWorld(t)
	state, env, _ := table(t)
	w.shop()
	p := w.controller(options{state: state, env: env})
	p.apply(w.shopSpec(10, "  back: {principal: web, upstream: shop, method: POST, path: /back, fields: {amount: {max: 10}}, daily: {amount: amount, max: 5, once: [X-Posel-Operation]}}\n"), 0)
	back := func(operation string) answer {
		return p.call(ask{method: "POST", host: shopHost, uri: "/back", body: `{"amount":1}`, header: map[string]string{"X-Posel-Operation": operation}})
	}
	back("operation-1").want(t, 200, "answered", "")
	var day struct{ Reservations []struct{ ID string } }
	if err := json.Unmarshal([]byte(p.ok("viewer", "limits", time.Now().UTC().Format(time.DateOnly))), &day); err != nil || len(day.Reservations) != 1 {
		t.Fatalf("%+v %v", day, err)
	}
	_, name, _ := strings.Cut(state, "table: ")
	name, _, _ = strings.Cut(name, ",")
	must(tables().PutItem(t.Context(), &dynamodb.PutItemInput{TableName: &name, Item: map[string]types.AttributeValue{
		"pk": &types.AttributeValueMemberS{Value: "reservation"}, "sk": &types.AttributeValueMemberS{Value: day.Reservations[0].ID},
		"record": &types.AttributeValueMemberS{Value: "null"}, "held": &types.AttributeValueMemberS{Value: "yes"},
	}}))
	for range 505 {
		back("operation-1").want(t, 503, "maybe-sent", "state-unavailable")
	}
	back("operation-2").want(t, 200, "answered", "")
	if status := p.ok("viewer", "status"); !strings.Contains(status, `"unwrittenOutcomes": 0`) {
		t.Errorf("%s", status)
	}
}

// An instance that cannot serve ends before it stores its spec, or the others would follow it.
func TestInstanceThatCannotServeStoresNoSpec(t *testing.T) {
	w := newWorld(t)
	w.shop()
	taken := must(net.Listen("tcp", "127.0.0.1:0"))
	defer taken.Close()
	w.secret("broken", "no certificate")
	first := w.controller(options{spec: w.shopSpec(10, "")})
	first.stop()
	bad := "'file://broken'"
	for name, c := range map[string]struct {
		o                    options
		from, to, wantReason string
	}{
		"the port for calls":        {options{addr: taken.Addr().String()}, "", "", "address already in use"},
		"the port for management":   {options{addr: freeAddress(), manage: taken.Addr().String()}, "", "", "management"},
		"the port for health":       {options{addr: freeAddress(), extra: "health: " + taken.Addr().String() + "\n"}, "", "", "health"},
		"the certificate for calls": {options{addr: freeAddress()}, "\ntls: {certificate: 'file://posel#certificate'", "\ntls: {certificate: " + bad, "tls"},
		"management's certificate":  {options{addr: freeAddress()}, "  tls: {certificate: 'file://posel#certificate'", "  tls: {certificate: " + bad, "management: tls"},
	} {
		c.o.name, c.o.spec = "second", w.shopSpec(99, "")
		w.managed(&c.o)
		config := w.bootstrap(&c.o)
		text := string(must(os.ReadFile(config)))
		if !strings.Contains(text, c.from) {
			t.Fatalf("%s: nothing to change in\n%s", name, text)
		}
		w.file("second.yaml", strings.Replace(text, c.from, c.to, 1))
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		out, err := exec.CommandContext(ctx, program, "run", "--config", config).CombinedOutput()
		cancel()
		if err == nil || !strings.Contains(string(out), c.wantReason) {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
	// Without a file an instance runs what is stored.
	p := w.controller(options{})
	if list := p.ok("viewer", "revisions"); strings.Count(list, `"hash"`) != 1 {
		t.Errorf("an instance that did not serve stored its spec:\n%s", list)
	}
	p.post(shopHost, "/refunds", `{"amount":50}`).refused(t, "field-refused")
}

// A spec from a file is applied at the start, once for the same content, and the API does not change it.
func TestSpecFromFile(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{spec: w.shopSpec(10, "")})
	p.post(shopHost, "/refunds", `{"amount":10}`).want(t, 200, "answered", "")
	next := w.file("next.yaml", w.shopSpec(99, ""))
	p.fails("from a file", "deployer", "apply", "-f", next, "--if-revision", "1")
	p.fails("from a file", "deployer", "rollback", "--to", "1", "--if-revision", "1")
	p.ok("deployer", "plan", "-f", next)
	p.ok("operator", "pause", "--upstream", "shop", "--reason", "incident")
	p.stop()

	p = w.controller(options{addr: p.addr, manage: p.manage, spec: w.shopSpec(10, "")})
	if list := p.ok("viewer", "revisions"); strings.Count(list, `"hash"`) != 1 {
		t.Errorf("the same spec again made a revision:\n%s", list)
	}
	p.stop()
	p = w.controller(options{addr: p.addr, manage: p.manage, spec: w.shopSpec(99, "")})
	p.post(shopHost, "/refunds", `{"amount":50}`).refused(t, "suspended")
	if audit := p.ok("auditor", "audit"); strings.Count(audit, `"bootstrap"`) != 2 {
		t.Errorf("the audit:\n%s", audit)
	}
	p.stop()

	w.file("posel.managed.yaml", strings.Replace(w.shopSpec(10, ""), "module: bearer", "module: bearerr", 1))
	for _, command := range []string{"check", "run"} {
		if out, err := exec.Command(program, command, "--config", w.path("posel.yaml")).CombinedOutput(); err == nil || !strings.Contains(string(out), "bearerr") {
			t.Errorf("%s with a spec that does not run: %v %s", command, err, out)
		}
	}
}
