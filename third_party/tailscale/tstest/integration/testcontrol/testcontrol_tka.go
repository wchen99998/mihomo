// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build ts_enable_tailnetlock

package testcontrol

import (
	"fmt"
	"log"
	"maps"
	"net/http"

	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tka"
	"github.com/metacubex/tailscale/tstest/tkatest"
	"github.com/metacubex/tailscale/util/must"
)

type tkaServerState struct {
	storage tka.CompactableChonk
}

func (s *Server) serveTKA(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "GET required for serveTKA", 400)
		return
	}

	switch r.URL.Path {
	case "/machine/tka/init/begin":
		s.serveTKAInitBegin(w, r)
	case "/machine/tka/init/finish":
		s.serveTKAInitFinish(w, r)
	case "/machine/tka/bootstrap":
		s.serveTKABootstrap(w, r)
	case "/machine/tka/sync/offer":
		s.serveTKASyncOffer(w, r)
	case "/machine/tka/sync/send":
		s.serveTKASyncSend(w, r)
	case "/machine/tka/sign":
		s.serveTKASign(w, r)
	default:
		s.serveUnhandled(w, r)
	}
}

func (s *Server) serveTKAInitBegin(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nodes := maps.Values(s.nodes)
	genesisAUM, err := tkatest.HandleTKAInitBegin(w, r, nodes)
	if err != nil {
		go panic(fmt.Sprintf("HandleTKAInitBegin: %v", err))
	}
	s.tkaState.storage = tka.ChonkMem()
	s.tkaState.storage.CommitVerifiedAUMs([]tka.AUM{*genesisAUM})
}

func (s *Server) serveTKAInitFinish(w http.ResponseWriter, r *http.Request) {
	signatures, err := tkatest.HandleTKAInitFinish(w, r)
	if err != nil {
		go panic(fmt.Sprintf("HandleTKAInitFinish: %v", err))
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for nodeID, sig := range signatures {
		for _, n := range s.nodes {
			if n.ID == nodeID {
				n.KeySignature = sig
			}
		}
	}
}

func (s *Server) serveTKABootstrap(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaState.storage == nil {
		http.Error(w, "no TKA state when calling serveTKABootstrap", 400)
		return
	}

	var genesis *tka.AUM
	allAUMs, err := s.tkaState.storage.AllAUMs()
	if err != nil {
		http.Error(w, "unable to retrieve all AUMs from TKA state", 500)
		return
	}
	for _, h := range allAUMs {
		aum := must.Get(s.tkaState.storage.AUM(h))
		if _, hasParent := aum.Parent(); !hasParent {
			genesis = &aum
			break
		}
	}
	if genesis == nil {
		http.Error(w, "unable to find genesis AUM in TKA state", 500)
		return
	}

	resp := tailcfg.TKABootstrapResponse{
		GenesisAUM: genesis.Serialize(),
	}
	_, err = tkatest.HandleTKABootstrap(w, r, resp)
	if err != nil {
		go panic(fmt.Sprintf("HandleTKABootstrap: %v", err))
	}
}

func (s *Server) serveTKASyncOffer(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaState.storage == nil {
		http.Error(w, "no TKA state when calling serveTKASyncOffer", 400)
		return
	}

	authority, err := tka.Open(s.tkaState.storage)
	if err != nil {
		go panic(fmt.Sprintf("serveTKASyncOffer: tka.Open: %v", err))
	}

	err = tkatest.HandleTKASyncOffer(w, r, authority, s.tkaState.storage)
	if err != nil {
		go panic(fmt.Sprintf("HandleTKASyncOffer: %v", err))
	}
}

func (s *Server) serveTKASyncSend(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaState.storage == nil {
		http.Error(w, "no TKA state when calling serveTKASyncSend", 400)
		return
	}

	authority, err := tka.Open(s.tkaState.storage)
	if err != nil {
		go panic(fmt.Sprintf("serveTKASyncSend: tka.Open: %v", err))
	}

	if err := tkatest.HandleTKASyncSend(w, r, authority, s.tkaState.storage); err != nil {
		go panic(fmt.Sprintf("HandleTKASyncSend: %v", err))
	}
}

func (s *Server) serveTKASign(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaState.storage == nil {
		http.Error(w, "no TKA state when calling serveTKASign", 400)
		return
	}

	authority, err := tka.Open(s.tkaState.storage)
	if err != nil {
		go panic(fmt.Sprintf("serveTKASign: tka.Open: %v", err))
	}

	sig, keyBeingSigned, err := tkatest.HandleTKASign(w, r, authority)
	if err != nil {
		go panic(fmt.Sprintf("HandleTKASign: %v", err))
	}
	s.nodes[*keyBeingSigned].KeySignature = *sig
	s.updateLocked("TKASign", s.nodeIDsLocked(0))
}

func (s *Server) populateTKAInfo(res *tailcfg.MapResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tkaState.storage == nil {
		return
	}
	heads, err := s.tkaState.storage.Heads()
	if err != nil {
		log.Printf("unable to get TKA heads: %v", err)
	} else if len(heads) != 1 {
		log.Printf("unable to get single TKA head, got %v", heads)
	} else {
		res.TKAInfo = &tailcfg.TKAInfo{
			Head: heads[0].Hash().String(),
		}
	}
}
