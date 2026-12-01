// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// IBCF binary. Configuration contract: nf/ibcf.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/ibcf"
)

func main() {
	app := ibcf.New(ibcf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("ibcf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("ibcf: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
