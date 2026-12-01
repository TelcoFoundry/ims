// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// TAS binary. Configuration contract: nf/tas.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/tas"
)

func main() {
	app := tas.New(tas.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("tas: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("tas: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
