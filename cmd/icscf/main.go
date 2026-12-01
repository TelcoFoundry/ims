// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// I-CSCF binary. Configuration contract: nf/icscf/app.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/icscf"
)

func main() {
	app := icscf.New(icscf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("icscf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("icscf: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
