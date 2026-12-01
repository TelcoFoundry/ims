// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// PCFSIM binary. Configuration contract: nf/pcfsim.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/pcfsim"
)

func main() {
	app := pcfsim.New(pcfsim.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("pcfsim: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("pcfsim: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
