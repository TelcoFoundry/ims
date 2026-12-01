// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// PRESENCE binary. Configuration contract: nf/presence/presence.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/presence"
)

func main() {
	app := presence.New(presence.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("presence: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("presence: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
