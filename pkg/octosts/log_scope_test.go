// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package octosts

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"strings"
	"testing"

	pboidc "chainguard.dev/sdk/proto/platform/oidc/v1"
	"github.com/chainguard-dev/clog"
)

// Scopes are logged before the caller is authenticated, so a line break in one
// must not start a new log line.
func TestExchangeQuotesScopesInLog(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	ctx := clog.WithLogger(context.Background(), clog.New(slog.Default().Handler()))

	for _, scopes := range [][]string{{"org\nFORGED"}, {"org\nFORGED", "other"}} {
		if _, err := (&sts{}).Exchange(ctx, &pboidc.ExchangeRequest{Identity: "id", Scopes: scopes}); err == nil {
			t.Fatal("Exchange succeeded without a token")
		}
	}
	if strings.Contains(buf.String(), "\nFORGED") {
		t.Errorf("scope started a new log line:\n%s", buf.String())
	}
}
