package manage

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/contember/posel/core"
)

type client struct{ server, certificate, key, ca string }

func (c *client) do(method, path string, in, out any) error {
	pair, err := tls.LoadX509KeyPair(c.certificate, c.key)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(c.ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("%s: no certificate", c.ca)
	}
	h := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: roots}},
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, strings.TrimSuffix(c.server, "/")+path, body)
	if err != nil {
		return err
	}
	res, err := h.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var p struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &p) != nil {
			p.Error = "not an answer of the management API"
		}
		return fmt.Errorf("%d: %s", res.StatusCode, p.Error)
	}
	return json.Unmarshal(raw, out)
}

// AddCommands adds the client's commands, which manage a running instance through its management API.
func AddCommands(root *cobra.Command) {
	c := &client{}
	f := root.PersistentFlags()
	f.StringVar(&c.server, "server", os.Getenv("POSEL_SERVER"), "address of the management API")
	f.StringVar(&c.certificate, "cert", os.Getenv("POSEL_CERT"), "client certificate file")
	f.StringVar(&c.key, "key", os.Getenv("POSEL_KEY"), "client key file")
	f.StringVar(&c.ca, "ca", os.Getenv("POSEL_CA"), "CA file of the management API")

	add := func(use, short string, run func(args []string) error, flags func(*cobra.Command), args cobra.PositionalArgs) {
		cmd := &cobra.Command{Use: use, Short: short, Args: args, SilenceUsage: true, RunE: func(_ *cobra.Command, args []string) error { return run(args) }}
		if flags != nil {
			flags(cmd)
		}
		root.AddCommand(cmd)
	}
	show := func(path string) func([]string) error {
		return func([]string) error {
			var out json.RawMessage
			if err := c.do(http.MethodGet, path, nil, &out); err != nil {
				return err
			}
			return printJSON(out)
		}
	}

	var file string
	fileFlag := func(cmd *cobra.Command) {
		cmd.Flags().StringVarP(&file, "file", "f", "", "spec file")
		_ = cmd.MarkFlagRequired("file")
	}
	read := func() (string, error) {
		raw, err := os.ReadFile(file)
		return string(raw), err
	}
	add("validate", "Checks a spec on the server without applying it", func([]string) error {
		spec, err := read()
		if err != nil {
			return err
		}
		var out json.RawMessage
		if err := c.do(http.MethodPost, "/v1/validate", planRequest{spec}, &out); err != nil {
			return err
		}
		fmt.Println("valid")
		return nil
	}, fileFlag, cobra.NoArgs)
	add("plan", "Shows what an apply would change", func([]string) error {
		spec, err := read()
		if err != nil {
			return err
		}
		var out applied
		if err := c.do(http.MethodPost, "/v1/plan", planRequest{spec}, &out); err != nil {
			return err
		}
		fmt.Printf("against revision %d\n", out.Revision)
		printChanges(&out)
		return nil
	}, fileFlag, cobra.NoArgs)

	var ifRevision int
	add("apply", "Applies a spec if the expected revision is still active", func([]string) error {
		spec, err := read()
		if err != nil {
			return err
		}
		var out applied
		if err := c.do(http.MethodPost, "/v1/apply", applyRequest{spec, &ifRevision}, &out); err != nil {
			return err
		}
		printChanges(&out)
		fmt.Printf("revision %d\n", out.Revision)
		return nil
	}, func(cmd *cobra.Command) {
		fileFlag(cmd)
		cmd.Flags().IntVar(&ifRevision, "if-revision", 0, "revision the change was planned against")
		_ = cmd.MarkFlagRequired("if-revision")
	}, cobra.NoArgs)

	var to, rollbackIf int
	add("rollback", "Applies an earlier spec again, as a new revision", func([]string) error {
		var out applied
		if err := c.do(http.MethodPost, "/v1/rollback", rollbackRequest{to, &rollbackIf}, &out); err != nil {
			return err
		}
		printChanges(&out)
		fmt.Printf("revision %d\n", out.Revision)
		return nil
	}, func(cmd *cobra.Command) {
		cmd.Flags().IntVar(&to, "to", 0, "revision to return to")
		cmd.Flags().IntVar(&rollbackIf, "if-revision", 0, "revision that is active now")
		_ = cmd.MarkFlagRequired("to")
		_ = cmd.MarkFlagRequired("if-revision")
	}, cobra.NoArgs)

	add("spec", "Prints the stored spec and whether it runs", show("/v1/spec"), nil, cobra.NoArgs)
	add("status", "Prints revisions, modules, and secrets' freshness", show("/v1/status"), nil, cobra.NoArgs)
	add("integrations", "Prints what each vendor's calls, stops, secrets and daily totals are like now", show("/v1/integrations"), nil, cobra.NoArgs)
	add("suspensions", "Lists the suspensions", show("/v1/suspensions"), nil, cobra.NoArgs)
	var before uint64
	var limit int
	for name, short := range map[string]string{"revisions": "Lists the revisions, the newest first", "audit": "Prints the audit, the newest first"} {
		add(name, short, func([]string) error {
			q := url.Values{"limit": {strconv.Itoa(limit)}}
			if before > 0 {
				q.Set("before", strconv.FormatUint(before, 10))
			}
			return show("/v1/" + name + "?" + q.Encode())(nil)
		}, func(cmd *cobra.Command) {
			cmd.Flags().Uint64Var(&before, "before", 0, "only items before this number")
			cmd.Flags().IntVar(&limit, "limit", defaultPage, "how many items")
		}, cobra.NoArgs)
	}

	var upstream, principal, grant, reason string
	var duration time.Duration
	add("pause", "Suspends an upstream, a principal or a grant and prints the ID for resume", func([]string) error {
		q := suspendRequest{Reason: reason, Expires: core.Duration(duration)}
		named := 0
		for kind, target := range map[string]string{"upstream": upstream, "principal": principal, "grant": grant} {
			if target != "" {
				q.Kind, q.Target = kind, target
				named++
			}
		}
		if named != 1 {
			return errors.New("name one of --upstream, --principal and --grant")
		}
		var out suspended
		if err := c.do(http.MethodPost, "/v1/suspensions", q, &out); err != nil {
			return err
		}
		if out.Warning != "" {
			fmt.Fprintln(os.Stderr, "warning:", out.Warning)
		}
		fmt.Println(out.ID)
		return nil
	}, func(cmd *cobra.Command) {
		cmd.Flags().StringVar(&upstream, "upstream", "", "upstream to stop")
		cmd.Flags().StringVar(&principal, "principal", "", "principal to stop")
		cmd.Flags().StringVar(&grant, "grant", "", "grant to stop")
		cmd.Flags().StringVar(&reason, "reason", "", "why")
		cmd.Flags().DurationVar(&duration, "for", 0, "how long; until resumed when absent")
		_ = cmd.MarkFlagRequired("reason")
	}, cobra.NoArgs)
	add("resume <id>", "Ends one suspension", func(args []string) error {
		var out json.RawMessage
		return c.do(http.MethodDelete, "/v1/suspensions/"+url.PathEscape(args[0]), nil, &out)
	}, nil, cobra.ExactArgs(1))
	add("refresh <upstream>", "Re-reads the secrets of an upstream now", func(args []string) error {
		var out refreshed
		if err := c.do(http.MethodPost, "/v1/refresh", refreshRequest{args[0]}, &out); err != nil {
			return err
		}
		for _, source := range core.SortedKeys(out.Secrets) {
			fmt.Printf("%s: %s\n", source, out.Secrets[source])
		}
		if !out.OK {
			return errors.New("not every secret could be read")
		}
		return nil
	}, nil, cobra.ExactArgs(1))

	add("limits <day>", "Lists what the calls of a day took from their daily limits", func(args []string) error {
		return show("/v1/limits/" + url.PathEscape(args[0]))(nil)
	}, nil, cobra.ExactArgs(1))
	var why string
	add("release <reservation> <attempt>", "Takes the amount of one attempt out of its day's total; the same operation still cannot be sent again", func(args []string) error {
		var out json.RawMessage
		return c.do(http.MethodPost, "/v1/reservations/"+url.PathEscape(args[0])+"/release", releaseRequest{args[1], why}, &out)
	}, func(cmd *cobra.Command) {
		cmd.Flags().StringVar(&why, "reason", "", "why, such as what the vendor shows")
		_ = cmd.MarkFlagRequired("reason")
	}, cobra.ExactArgs(2))

	var q ExplainRequest
	var bodyFile string
	add("explain", "Judges a call without sending it", func([]string) error {
		if bodyFile != "" {
			raw, err := os.ReadFile(bodyFile)
			if err != nil {
				return err
			}
			if !utf8.Valid(raw) {
				return fmt.Errorf("%s is not text in UTF-8, which explain cannot judge", bodyFile)
			}
			text := string(raw)
			q.Body = &text
		}
		var out json.RawMessage
		if err := c.do(http.MethodPost, "/v1/explain", q, &out); err != nil {
			return err
		}
		return printJSON(out)
	}, func(cmd *cobra.Command) {
		cmd.Flags().StringVar(&q.Principal, "principal", "", "who calls")
		cmd.Flags().StringVar(&q.Upstream, "upstream", "", "upstream ID")
		cmd.Flags().StringVar(&q.Method, "method", "GET", "method")
		cmd.Flags().StringVar(&q.Path, "path", "", "path with query")
		cmd.Flags().StringVar(&q.ContentType, "content-type", "application/json", "type of the body")
		cmd.Flags().StringVar(&bodyFile, "body", "", "file with the body")
	}, cobra.NoArgs)
}

func printChanges(a *applied) {
	if len(a.Changes) == 0 {
		fmt.Println("no changes")
	}
	for _, line := range a.Changes {
		fmt.Println(line)
	}
}

func printJSON(raw json.RawMessage) error {
	out, err := json.MarshalIndent(raw, "", "  ")
	if err == nil {
		fmt.Println(string(out))
	}
	return err
}
