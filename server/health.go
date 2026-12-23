package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/contember/posel/core"
)

const healthTimeout = 3 * time.Second

// health answers a platform that asks whether to send calls here. It is plain HTTP and tells nothing about the spec.
func health(ctx context.Context, app *core.App) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		status, state := http.StatusOK, "ready"
		if _, spec := app.Active(); spec == nil {
			status, state = http.StatusServiceUnavailable, "no revision runs"
		}
		if ctx.Err() != nil {
			status, state = http.StatusServiceUnavailable, "stopping"
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"state": state})
	})
	return mux
}

// Healthy asks the instance that runs with these settings on this machine. An image without a shell has no other way.
func Healthy(ctx context.Context, b *Bootstrap) error {
	if b.Health == "" {
		return errors.New("the bootstrap has no health address")
	}
	host, port, err := net.SplitHostPort(b.Health)
	if err != nil {
		return fmt.Errorf("health: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/health", nil)
	if err != nil {
		return err
	}
	// Not through a proxy from the environment.
	res, err := new(http.Transport).RoundTrip(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var answer struct{ State string }
	if err := json.NewDecoder(res.Body).Decode(&answer); err != nil || res.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", answer.State)
	}
	return nil
}
