// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_enable_appconnectors

package appc

func (e *AppConnector) ObserveDNSResponse(res []byte) error { return nil }
