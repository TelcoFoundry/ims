// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Statestore binary (session-state tier). Contract:
// nf/statestore/statestore.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/statestore"
)

func main() {
	app := statestore.New(statestore.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("statestore: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("statestore: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
