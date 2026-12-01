// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// MGCF binary. Configuration contract: nf/mgcf/mgcf.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/mgcf"
)

func main() {
	app := mgcf.New(mgcf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("mgcf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("mgcf: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
