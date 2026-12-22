// Package caddycmd stands in for Caddy's command line: run and validate, with an adapter.
package caddycmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type Command struct {
	Name, Short string
	CobraFunc   func(*cobra.Command)
}

var root = &cobra.Command{Use: "posel", SilenceUsage: true}

func RegisterCommand(c Command) {
	cmd := &cobra.Command{Use: c.Name, Short: c.Short}
	c.CobraFunc(cmd)
	root.AddCommand(cmd)
}

type config struct {
	Admin   json.RawMessage `json:"admin"`
	Logging struct {
		Logs map[string]struct {
			Level   zapcore.Level   `json:"level"`
			Encoder json.RawMessage `json:"encoder"`
		} `json:"logs"`
	} `json:"logging"`
	Apps struct {
		HTTP struct {
			Servers map[string]*caddyhttp.Server `json:"servers"`
			Grace   caddy.Duration               `json:"grace_period"`
		} `json:"http"`
		TLS struct {
			Certificates struct {
				Files []caddyhttp.Certificate `json:"load_files"`
			} `json:"certificates"`
		} `json:"tls"`
		Posel json.RawMessage `json:"posel"`
	} `json:"apps"`
}

type instance struct {
	config
	app     caddy.App
	servers []*http.Server
	cancel  context.CancelFunc
}

func load(file, adapter string) (*instance, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if a := caddyconfig.Adapters[adapter]; a != nil {
		if raw, _, err = a.Adapt(raw, map[string]any{"filename": file}); err != nil {
			return nil, err
		}
	}
	i := &instance{}
	if err := caddy.StrictUnmarshalJSON(raw, &i.config); err != nil {
		return nil, err
	}
	encoder := zap.NewProductionEncoderConfig()
	caddy.SetLog(zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(encoder), zapcore.Lock(os.Stderr), i.Logging.Logs["default"].Level)))
	ctx, cancel := caddy.NewContext(caddy.Context{})
	i.cancel = cancel
	app, err := ctx.LoadApp("posel", i.Apps.Posel)
	if err != nil {
		cancel()
		return nil, err
	}
	i.app = app
	for _, s := range i.Apps.HTTP.Servers {
		server, err := s.Build(ctx, i.Apps.TLS.Certificates.Files)
		if err != nil {
			cancel()
			return nil, err
		}
		i.servers = append(i.servers, server)
	}
	return i, nil
}

func (i *instance) run() error {
	if err := i.app.Start(); err != nil {
		return err
	}
	failed := make(chan error, len(i.servers))
	for _, s := range i.servers {
		l, err := net.Listen("tcp", s.Addr)
		if err != nil {
			return err
		}
		go func() {
			if err := s.ServeTLS(l, "", ""); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}
	stop, done := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer done()
	select {
	case err := <-failed:
		return err
	case <-stop.Done():
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i.Apps.HTTP.Grace))
	defer cancel()
	for _, s := range i.servers {
		_ = s.Shutdown(ctx)
	}
	err := i.app.Stop()
	i.cancel()
	return err
}

func Main() {
	var file, adapter string
	add := func(name, short string, then func(*instance) error) {
		cmd := &cobra.Command{Use: name, Short: short, RunE: func(*cobra.Command, []string) error {
			i, err := load(file, adapter)
			if err != nil {
				return err
			}
			return then(i)
		}}
		cmd.Flags().StringVar(&file, "config", "", "configuration file")
		cmd.Flags().StringVar(&adapter, "adapter", "", "its format")
		root.AddCommand(cmd)
	}
	add("run", "Runs the server", (*instance).run)
	add("validate", "Checks a configuration", func(*instance) error { fmt.Println("valid"); return nil })
	if root.Execute() != nil {
		os.Exit(1)
	}
}
