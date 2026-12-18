// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !darwin

package netmon

// ClearLastKnownDefaultRouteInterface is a no-op on non-Darwin platforms.
func ClearLastKnownDefaultRouteInterface() {}
