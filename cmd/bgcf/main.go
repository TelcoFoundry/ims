// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// BGCF binary. Configuration contract: nf/bgcf/bgcf.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/bgcf"
)

func main() {
	app := bgcf.New(bgcf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("bgcf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("bgcf: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
