// Command posel runs the gateway and manages a running one.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // days of limits, also where the system has no time zones

	"github.com/spf13/cobra"

	"github.com/contember/posel/manage"
	_ "github.com/contember/posel/modules/bearer"
	_ "github.com/contember/posel/modules/clientcert"
	_ "github.com/contember/posel/modules/gpwebpay"
	_ "github.com/contember/posel/modules/header"
	_ "github.com/contember/posel/modules/identity"
	_ "github.com/contember/posel/modules/login"
	_ "github.com/contember/posel/modules/provider"
	"github.com/contember/posel/server"
)

func main() {
	root := &cobra.Command{Use: "posel", Short: "A gateway that keeps the keys to external APIs", SilenceUsage: true}
	var config string
	withConfig := func(use, short string, run func(*server.Bootstrap) error) {
		cmd := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
			b, err := server.ReadBootstrap(config)
			if err != nil {
				return err
			}
			return run(b)
		}}
		cmd.Flags().StringVarP(&config, "config", "c", "", "bootstrap file")
		_ = cmd.MarkFlagRequired("config")
		root.AddCommand(cmd)
	}
	withConfig("run", "Runs the gateway until it is told to end", func(b *server.Bootstrap) error {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		// A second signal ends the process at once.
		context.AfterFunc(ctx, stop)
		return server.Run(ctx, b, os.Stderr)
	})
	withConfig("check", "Checks a bootstrap file and its spec without starting", func(b *server.Bootstrap) error { return server.Check(b, os.Stderr) })
	withConfig("health", "Asks the instance with this bootstrap on this machine whether it is ready", func(b *server.Bootstrap) error {
		return server.Healthy(context.Background(), b)
	})
	manage.AddCommands(root)
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
