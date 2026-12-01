// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// SMSC binary. Configuration contract: nf/smsc.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/smsc"
)

func main() {
	app := smsc.New(smsc.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("smsc: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("smsc: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
