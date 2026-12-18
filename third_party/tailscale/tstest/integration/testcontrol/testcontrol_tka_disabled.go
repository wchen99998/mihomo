// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_enable_tailnetlock

package testcontrol

import (
	"net/http"

	"github.com/metacubex/tailscale/tailcfg"
)

type tkaServerState struct{}

func (s *Server) serveTKA(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "TKA disabled in this build", http.StatusNotImplemented)
}

func (s *Server) populateTKAInfo(res *tailcfg.MapResponse) {}
