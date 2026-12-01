// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P-CSCF binary. All configuration is environment variables — see
// nf/pcscf/app.go for the contract.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/pcscf"
)

func main() {
	app := pcscf.New(pcscf.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("pcscf: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("pcscf: run", "err", err)
		// EXIT NON-ZERO. A failed start that falls through to a
		// plain return shows as "Completed" in an orchestrator —
		// indistinguishable from a clean shutdown.
		os.Exit(1)
	}
}
