// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// ENUM/DNS binary. Configuration contract: nf/enumdns/enumdns.go.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/TelcoFoundry/ims/nf/enumdns"
)

func main() {
	app := enumdns.New(enumdns.ConfigFromEnv())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("enumdns: starting")
	if err := app.Run(ctx); err != nil {
		slog.Error("enumdns: run", "err", err)
		os.Exit(1) // see cmd/pcscf/main.go: never exit 0 on failure
	}
}
