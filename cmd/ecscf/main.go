// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// ECSCF binary. Configuration contract: nf/ecscf.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/ecscf"
)

func main() {
	app := ecscf.New(ecscf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("ecscf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("ecscf: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
