// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_enable_aws

package wif

import (
	"context"
	"errors"
)

func acquireAWSWebIdentityToken(ctx context.Context, audience string) (string, error) {
	return "", errors.New("AWS EC2/ECS automatic WIF token retrieval is disabled in this build (rebuild with -tags ts_enable_aws or pass id-token explicitly)")
}
