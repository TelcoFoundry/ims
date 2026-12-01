// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// MRF binary. Configuration contract: nf/mrf.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/mrf"
)

func main() {
	app := mrf.New(mrf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("mrf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("mrf: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
