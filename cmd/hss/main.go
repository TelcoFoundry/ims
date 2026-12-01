// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HSS binary. Configuration contract: nf/hss/app.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/hss"
)

func main() {
	app := hss.New(hss.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("hss: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("hss: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
