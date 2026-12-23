package server

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/contember/posel/core"
	"github.com/contember/posel/manage"
	"github.com/contember/posel/state"
)

const (
	defaultGrace = 20 * time.Second
	// lastWords is for telling callers the outcome of the calls that did not finish in time.
	lastWords = 2 * time.Second
	// defaultFollow is how often an instance looks for the changes of others.
	defaultFollow = 5 * time.Second
)

func newLogger(b *Bootstrap, logs io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: b.LogLevel}))
}

func newApp(b *Bootstrap, ledger core.Ledger, logger *slog.Logger) (*core.App, error) {
	return core.New(core.Config{
		Providers: b.Providers, Refresh: time.Duration(b.Secrets.Refresh), MaxStale: time.Duration(b.Secrets.MaxStaleness), Network: b.Network,
		CallerTimeout: time.Duration(b.CallerTimeout), Ledger: ledger,
	}, logger)
}

func readSpec(path string) (*core.Spec, error) {
	doc, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	spec, err := core.ParseSpec(doc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return spec, nil
}

func openState(ctx context.Context, s State, log *slog.Logger) (state.Store, error) {
	if s.DynamoDB != nil {
		return state.OpenDynamo(ctx, *s.DynamoDB, log)
	}
	return state.OpenFile(s.File)
}

// newController needs no store for a check, which only builds it.
func newController(app *core.App, store state.Store, m *Management, log *slog.Logger) (*manage.Controller, error) {
	c, err := manage.NewController(app, store, m.Roles, log)
	if err == nil && m.Identity != nil {
		var source core.IdentitySource
		if source, err = app.Identity(m.Identity); err == nil {
			err = c.Admit(source, m.Callers)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("management: %w", err)
	}
	return c, nil
}

// Check says whether an instance would start with these settings. It reads no secret and opens no port.
func Check(b *Bootstrap, logs io.Writer) error {
	logger := newLogger(b, logs)
	app, err := newApp(b, nil, logger)
	if err != nil {
		return err
	}
	defer app.Close()
	refs := []string{b.TLS.Certificate, b.TLS.Key}
	if m := b.Management; m != nil {
		if _, err := newController(app, nil, m, logger); err != nil {
			return err
		}
		refs = append(refs, m.TLS.Certificate, m.TLS.Key, m.TLS.ClientCA)
	}
	for _, ref := range refs {
		if err := app.Secrets.Check(ref); err != nil {
			return fmt.Errorf("tls: %w", err)
		}
	}
	path := b.Spec
	if b.Management != nil {
		path = b.Management.Spec
	}
	if path == "" {
		return nil
	}
	spec, err := readSpec(path)
	if err != nil {
		return err
	}
	_, err = app.Check(spec)
	return err
}

// Run serves until the context ends, then lets the running calls finish.
func Run(ctx context.Context, b *Bootstrap, logs io.Writer) (err error) {
	logger := newLogger(b, logs)
	var store state.Store
	var ledger core.Ledger
	if b.Management != nil {
		var failed error
		if store, failed = openState(ctx, b.Management.State, logger); failed != nil {
			return failed
		}
		defer func() { err = errors.Join(err, store.Close()) }()
		ledger = store
	}
	app, err := newApp(b, ledger, logger)
	if err != nil {
		return err
	}
	defer app.Close()

	failed := make(chan error, 3)
	var management *listener
	fix := func() error { return nil }
	if m := b.Management; m != nil {
		controller, err := newController(app, store, m, logger)
		if err != nil {
			return err
		}
		// Before any port is open, so no call can slip past a stored suspension.
		if err := controller.Restore(ctx); err != nil {
			return err
		}
		if m.Spec != "" {
			spec, err := readSpec(m.Spec)
			if err != nil {
				return err
			}
			fix = func() error {
				if err := controller.Fix(ctx, spec); err != nil {
					return fmt.Errorf("%s: %w", m.Spec, err)
				}
				return nil
			}
		}
		if m.State.DynamoDB != nil {
			// Until the last call has ended: a stop at another instance holds for it too.
			following, stop := context.WithCancel(context.WithoutCancel(ctx))
			followed := make(chan struct{})
			go func() {
				defer close(followed)
				controller.Follow(following, cmp.Or(time.Duration(m.State.Refresh), defaultFollow))
			}()
			defer func() { stop(); <-followed }()
		}
		management, err = listen(ctx, app, m.Listen, m.TLS.KeyPair, &clients{m.TLS.ClientCA, m.Identity == nil}, controller.Handler(), logger, b.CallerTimeout)
		if err != nil {
			return fmt.Errorf("management: %w", err)
		}
		// The client's certificate is checked in the handshake, so a connection that stays open would keep a role that
		// was taken away.
		management.server.SetKeepAlivesEnabled(false)
		defer management.close()
	} else {
		spec, err := readSpec(b.Spec)
		if err != nil {
			return err
		}
		next, err := app.Prepare(spec)
		if err != nil {
			return err
		}
		app.Publish(next, 0)
	}
	proxy, err := listen(ctx, app, b.Listen, b.TLS, nil, app, logger, b.CallerTimeout)
	if err != nil {
		return err
	}
	defer proxy.close()
	var probes net.Listener
	if b.Health != "" {
		if probes, err = new(net.ListenConfig).Listen(ctx, "tcp", b.Health); err != nil {
			return fmt.Errorf("health: %w", err)
		}
		defer probes.Close()
	}
	// The others that share the state follow what this stores, so an instance that cannot serve must have ended by now.
	if err := fix(); err != nil {
		return err
	}
	for _, l := range []*listener{management, proxy} {
		if l != nil {
			go func() { failed <- l.server.Serve(l.socket) }()
		}
	}
	if probes != nil {
		checks := &http.Server{Handler: health(ctx, app), ReadTimeout: healthTimeout, WriteTimeout: healthTimeout, MaxHeaderBytes: 8 << 10, ErrorLog: app.LibraryLog()}
		defer checks.Close()
		go func() { failed <- checks.Serve(probes) }()
	}
	logger.Info("listening", "address", b.Listen, "binary", core.Binary())

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	grace := time.Duration(b.GracePeriod)
	if grace == 0 {
		grace = defaultGrace
	}
	logger.Info("stopping", "grace", grace.String())
	// Management goes last: an operator can still stop an integration while its calls finish.
	if !proxy.finish(grace) {
		logger.Warn("calls did not finish in time and were cut")
		app.Stop()
		proxy.finish(lastWords)
	}
	if management != nil {
		management.finish(lastWords)
	}
	return nil
}

type listener struct {
	server *http.Server
	socket net.Listener
	tls    *certificate
}

// listen opens a port once its certificate is there: an instance that cannot serve must not look started.
func listen(ctx context.Context, app *core.App, address string, pair KeyPair, who *clients, handler http.Handler, log *slog.Logger, callerTimeout core.Duration) (*listener, error) {
	material, err := newCertificate(app.Secrets, pair, who, log)
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	if _, err := material.load(ctx); err != nil {
		material.close()
		return nil, fmt.Errorf("tls: %w", err)
	}
	socket, err := new(net.ListenConfig).Listen(ctx, "tcp", address)
	if err != nil {
		material.close()
		return nil, err
	}
	patience := time.Duration(callerTimeout)
	if patience == 0 {
		patience = core.DefaultCallerTimeout
	}
	return &listener{
		// Both limits hold for a whole request and answer. Go lifts the first once the request is here, the core moves
		// the second with every part of an answer, which may be a stream.
		server: &http.Server{
			Handler: handler, ReadHeaderTimeout: min(10*time.Second, patience), ReadTimeout: patience, WriteTimeout: patience,
			IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10, ErrorLog: app.LibraryLog(),
		},
		socket: tls.NewListener(socket, &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: material.handshake}),
		tls:    material,
	}, nil
}

// finish takes no new connections and says whether all calls ended in time.
func (l *listener) finish(limit time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return !errors.Is(l.server.Shutdown(ctx), context.DeadlineExceeded)
}

func (l *listener) close() {
	_ = l.server.Close()
	_ = l.socket.Close()
	l.tls.close()
}
