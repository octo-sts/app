// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	pboidc "chainguard.dev/sdk/proto/platform/oidc/v1"
	"github.com/octo-sts/app/pkg/envconfig"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type metricsTokenService struct {
	pboidc.UnimplementedSecurityTokenServiceServer
}

func (*metricsTokenService) Exchange(_ context.Context, req *pboidc.ExchangeRequest) (*pboidc.RawToken, error) {
	if req.GetIdentity() == "denied" {
		return nil, status.Error(codes.PermissionDenied, "policy denied")
	}
	return &pboidc.RawToken{Token: "test-token"}, nil
}

func TestExchangeServerMetrics(t *testing.T) {
	snapshot := func(t *testing.T) (map[string]float64, uint64) {
		t.Helper()
		families, err := prometheus.DefaultGatherer.Gather()
		if err != nil {
			t.Fatal(err)
		}
		handled := map[string]float64{}
		var observations uint64
		for _, family := range families {
			for _, metric := range family.GetMetric() {
				var method, code string
				for _, label := range metric.GetLabel() {
					switch label.GetName() {
					case "grpc_method":
						method = label.GetValue()
					case "grpc_code":
						code = label.GetValue()
					}
				}
				if method != "Exchange" {
					continue
				}
				switch family.GetName() {
				case "grpc_server_handled_total":
					for _, label := range metric.GetLabel() {
						if label.GetName() == "cgclientid" {
							t.Error("exchange metrics must not include caller-controlled client IDs")
						}
					}
					handled[code] += metric.GetCounter().GetValue()
				case "grpc_server_handling_seconds":
					buckets := metric.GetHistogram().GetBucket()
					if len(buckets) < 2 || buckets[len(buckets)-2].GetUpperBound() != 30 || buckets[len(buckets)-1].GetUpperBound() != 60 {
						t.Error("exchange latency histogram must include 30s and 60s buckets")
					}
					observations += metric.GetHistogram().GetSampleCount()
				}
			}
		}
		return handled, observations
	}

	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("metrics=%t", enabled), func(t *testing.T) {
			before, beforeObservations := snapshot(t)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			d := newDuplex(0, enabled)
			d.Loopback = listener.Addr().String()
			pboidc.RegisterSecurityTokenServiceServer(d.Server, &metricsTokenService{})
			if err := d.RegisterHandler(t.Context(), pboidc.RegisterSecurityTokenServiceHandlerFromEndpoint); err != nil {
				t.Fatal(err)
			}
			serveErr := make(chan error, 1)
			go func() { serveErr <- d.Serve(t.Context(), listener) }()
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := d.Shutdown(ctx); err != nil {
					t.Error(err)
				}
				if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
					t.Errorf("Serve() = %v", err)
				}
			})
			client := &http.Client{Timeout: 5 * time.Second}
			for _, tc := range []struct {
				identity string
				status   int
			}{{"allowed", http.StatusOK}, {"denied", http.StatusForbidden}} {
				resp, err := client.Get("http://" + listener.Addr().String() + "/sts/exchange?identity=" + tc.identity)
				if err != nil {
					t.Fatal(err)
				}
				var body map[string]any
				err = json.NewDecoder(resp.Body).Decode(&body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != tc.status {
					t.Fatalf("%s status = %d, want %d", tc.identity, resp.StatusCode, tc.status)
				}
				if tc.status == http.StatusOK && body["token"] != "test-token" {
					t.Fatalf("unexpected token response: %v", body)
				}
			}
			conn, err := grpc.NewClient(d.Loopback, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			for _, id := range []string{"client-one", "client-two"} {
				ctx := metadata.AppendToOutgoingContext(t.Context(), "cgclientid", id)
				if _, err := pboidc.NewSecurityTokenServiceClient(conn).Exchange(ctx, &pboidc.ExchangeRequest{Identity: "allowed"}); err != nil {
					t.Fatal(err)
				}
			}
			after, afterObservations := snapshot(t)
			want := float64(0)
			if enabled {
				want = 1
			}
			for _, code := range []string{"OK", "PermissionDenied"} {
				wantCode := want
				if code == "OK" {
					wantCode *= 3
				}
				if delta := after[code] - before[code]; delta != wantCode {
					t.Errorf("%s count delta = %g, want %g", code, delta, wantCode)
				}
			}
			if delta := afterObservations - beforeObservations; delta != uint64(4*want) {
				t.Errorf("latency observation delta = %d, want %g", delta, 4*want)
			}
		})
	}
}

func TestBuildRouterAppMembership(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "app.pem")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("YAML keeps membership in the selected pool", func(t *testing.T) {
		config := fmt.Sprintf(`orgs:
  - name: Org-A
    org_policy_only: true
    apps:
      - app_id: 101
        app_name: ci-a
        private_key_file: %[1]q
      - app_id: 201
        app_name: deploy
        private_key_file: %[1]q
  - name: Org-B
    org_policy_only: false
    apps:
      - app_id: 102
        app_name: ci-b
        private_key_file: %[1]q
  - name: "*"
    apps:
      - app_id: 301
        app_name: ci-fallback
        private_key_file: %[1]q
`, keyPath)
		configPath := filepath.Join(t.TempDir(), "apps.yaml")
		if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		router, total, apps, closers, err := buildRouterFromYAML(t.Context(), &envconfig.EnvConfig{AppConfigFile: configPath}, nil, nil)
		for _, closer := range closers {
			t.Cleanup(func() { _ = closer.Close() })
		}
		if err != nil {
			t.Fatal(err)
		}
		if total != 4 {
			t.Errorf("total apps = %d, want 4", total)
		}
		if want := map[string]int64{"ci-a": 101, "ci-b": 102, "deploy": 201, "ci-fallback": 301}; !maps.Equal(apps.Names, want) {
			t.Errorf("global app names = %v, want %v", apps.Names, want)
		}
		for owner, want := range map[string]map[int64]bool{
			"ORG-A":       {101: true, 201: true},
			"org-b":       {102: true},
			"another-org": {301: true},
		} {
			pool, err := router.GetPool(owner)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(pool.AppIDs, want) || pool.AppCount != len(want) {
				t.Errorf("pool for %q = (%v, %d apps), want (%v, %d apps)", owner, pool.AppIDs, pool.AppCount, want, len(want))
			}
			switch owner {
			case "ORG-A":
				if pool.OrgPolicyOnly == nil || !*pool.OrgPolicyOnly {
					t.Error("Org-A should enable org policy only")
				}
			case "org-b":
				if pool.OrgPolicyOnly == nil || *pool.OrgPolicyOnly {
					t.Error("Org-B should disable org policy only")
				}
			case "another-org":
				if pool.OrgPolicyOnly != nil {
					t.Error("fallback should inherit the default")
				}
			}
		}
	})

	t.Run("legacy environment retains all wildcard apps", func(t *testing.T) {
		cfg := &envconfig.EnvConfig{AppIDs: []int64{101, 102}, AppSecretCertificateFile: keyPath}
		router, total, apps, closers, err := buildRouterFromEnv(t.Context(), cfg, nil, nil)
		for _, closer := range closers {
			t.Cleanup(func() { _ = closer.Close() })
		}
		if err != nil {
			t.Fatal(err)
		}
		pool, err := router.GetPool("any-org")
		if err != nil {
			t.Fatal(err)
		}
		want := map[int64]bool{101: true, 102: true}
		if !maps.Equal(pool.AppIDs, want) || !maps.Equal(apps.IDs, want) || total != len(want) {
			t.Errorf("pool IDs = %v, global IDs = %v, total = %d; want %v and total %d", pool.AppIDs, apps.IDs, total, want, len(want))
		}
	})
}
