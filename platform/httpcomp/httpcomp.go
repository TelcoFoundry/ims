// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package httpcomp — an http.Server as a lifecycle.Component.
//
// Every NF runs (at least) two HTTP listeners besides its protocol
// sockets: probe/admin and metrics. This wrapper gives them uniform
// start/stop semantics: bind synchronously at Start (so a port
// conflict fails the boot, not the first scrape) and drain via
// Shutdown on Stop.
package httpcomp

import (
	"context"
	"net"
	"net/http"

	"github.com/TelcoFoundry/ims/platform/lifecycle"
)

// New wraps addr+handler as a lifecycle.Component.
func New(name, addr string, h http.Handler) lifecycle.Component {
	srv := &http.Server{Addr: addr, Handler: h}
	return lifecycle.Func{
		CompName: name,
		StartFunc: func(context.Context) error {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return err
			}
			go srv.Serve(ln)
			return nil
		},
		StopFunc: func(ctx context.Context) error { return srv.Shutdown(ctx) },
	}
}
