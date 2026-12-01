// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// S-CSCF binary. Configuration contract: nf/scscf/app.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/scscf"
)

func main() {
	app := scscf.New(scscf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("scscf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("scscf: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
