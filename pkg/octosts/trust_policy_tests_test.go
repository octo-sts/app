// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package octosts

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"sigs.k8s.io/yaml"
)

const testIssuer = "https://token.actions.githubusercontent.com"

func TestParseTrustPolicyTests(t *testing.T) {
	tooMany := new(strings.Builder)
	tooMany.WriteString("tests:\n")
	for i := range maxTrustPolicyTests + 1 {
		fmt.Fprintf(tooMany, "- {name: t%d, expect: allow, token: {issuer: %q, subject: s}}\n", i, testIssuer)
	}

	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{{
		name: "valid",
		raw: `
tests:
- name: main
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:org/repo:ref:refs/heads/main
    audience: [octo-sts.dev]
    claims:
      run_attempt: "1"
  expect: allow
- name: other
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:org/repo:ref:refs/heads/other
  expect: deny
`,
	}, {
		name:    "unknown field",
		raw:     "tests:\n- name: a\n  expect: allow\n  allow: true\n  token: {issuer: " + testIssuer + ", subject: s}\n",
		wantErr: "parsing trust policy tests",
	}, {
		name:    "empty",
		raw:     "",
		wantErr: "no tests",
	}, {
		name:    "no tests",
		raw:     "tests: []\n",
		wantErr: "no tests",
	}, {
		name:    "too many",
		raw:     tooMany.String(),
		wantErr: "at most 200 tests",
	}, {
		name:    "missing name",
		raw:     "tests:\n- expect: allow\n  token: {issuer: " + testIssuer + ", subject: s}\n",
		wantErr: "test 1 has no name",
	}, {
		name:    "duplicate name",
		raw:     "tests:\n- {name: a, expect: allow, token: {issuer: " + testIssuer + ", subject: s}}\n- {name: a, expect: deny, token: {issuer: " + testIssuer + ", subject: s}}\n",
		wantErr: `test name "a" is used twice`,
	}, {
		name:    "missing expect",
		raw:     "tests:\n- {name: a, token: {issuer: " + testIssuer + ", subject: s}}\n",
		wantErr: "expect must be",
	}, {
		name:    "unknown expect",
		raw:     "tests:\n- {name: a, expect: allowed, token: {issuer: " + testIssuer + ", subject: s}}\n",
		wantErr: "expect must be",
	}, {
		name:    "invalid issuer",
		raw:     "tests:\n- {name: a, expect: allow, token: {issuer: not-a-url, subject: s}}\n",
		wantErr: "invalid issuer",
	}, {
		name:    "missing subject",
		raw:     "tests:\n- {name: a, expect: allow, token: {issuer: " + testIssuer + "}}\n",
		wantErr: "invalid subject",
	}, {
		name:    "invalid audience",
		raw:     "tests:\n- {name: a, expect: allow, token: {issuer: " + testIssuer + ", subject: s, audience: ['']}}\n",
		wantErr: "invalid audience",
	}, {
		name:    "sub set as a claim",
		raw:     "tests:\n- {name: a, expect: allow, token: {issuer: " + testIssuer + ", subject: s, claims: {sub: x}}}\n",
		wantErr: "set the sub claim with the token's subject field",
	}, {
		name:    "aud set as a claim",
		raw:     "tests:\n- {name: a, expect: allow, token: {issuer: " + testIssuer + ", subject: s, claims: {aud: x}}}\n",
		wantErr: "set the aud claim with the token's audience field",
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTrustPolicyTests([]byte(tt.raw))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ParseTrustPolicyTests() = %v", err)
				}
				if len(got.Tests) != 2 {
					t.Errorf("got %d tests, want 2", len(got.Tests))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("ParseTrustPolicyTests() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestRunTests(t *testing.T) {
	// The policy refuses a re-run: only the first attempt of a run on main
	// may federate.
	policy := `
issuer: https://token.actions.githubusercontent.com
subject: repo:org/repo:ref:refs/heads/main
claim_pattern:
  run_attempt: "1"
  repository_visibility: "false|private"
`
	tests := []struct {
		name    string
		policy  string
		tests   string
		wantErr []string
	}{{
		name:   "every expectation holds",
		policy: policy,
		tests: `
tests:
- name: first attempt
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: "1", repository_visibility: private}}
  expect: allow
- name: second attempt
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: "2", repository_visibility: private}}
  expect: deny
- name: tenth attempt
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: "10", repository_visibility: private}}
  expect: deny
- name: no run_attempt
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {repository_visibility: private}}
  expect: deny
- name: numeric run_attempt
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: 1, repository_visibility: private}}
  expect: deny
- name: bool claim is matched as a string
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: "1", repository_visibility: false}}
  expect: allow
- name: other branch
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/dev", claims: {run_attempt: "1", repository_visibility: private}}
  expect: deny
- name: other issuer
  token: {issuer: "https://issuer.example.com", subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: "1", repository_visibility: private}}
  expect: deny
`,
	}, {
		name:   "wrong expectations are each reported",
		policy: policy,
		tests: `
tests:
- name: first attempt
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: "1", repository_visibility: private}}
  expect: deny
- name: second attempt
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/main", claims: {run_attempt: "2", repository_visibility: private}}
  expect: allow
- name: holds
  token: {issuer: ` + testIssuer + `, subject: "repo:org/repo:ref:refs/heads/dev"}
  expect: deny
`,
		wantErr: []string{
			"2 of 3 trust policy tests failed",
			`test "first attempt": expected deny, but the policy accepts the token`,
			`test "second attempt": expected allow, but the policy refuses the token: trust policy: claim "run_attempt" did not match`,
		},
	}, {
		name:   "claim_pattern on sub sees the subject",
		policy: "issuer: " + testIssuer + "\nsubject_pattern: .*\nclaim_pattern:\n  sub: repo:org/.*\n",
		tests: `
tests:
- {name: in org, expect: allow, token: {issuer: ` + testIssuer + `, subject: "repo:org/a:ref:refs/heads/main"}}
- {name: other org, expect: deny, token: {issuer: ` + testIssuer + `, subject: "repo:evil/a:ref:refs/heads/main"}}
`,
	}, {
		name:   "audience is checked when named",
		policy: "issuer: " + testIssuer + "\nsubject: s\naudience: aud-a\n",
		tests: `
tests:
- {name: matching, expect: allow, token: {issuer: ` + testIssuer + `, subject: s, audience: [aud-b, aud-a]}}
- {name: other, expect: deny, token: {issuer: ` + testIssuer + `, subject: s, audience: [aud-b]}}
- {name: unnamed, expect: allow, token: {issuer: ` + testIssuer + `, subject: s}}
`,
	}, {
		name:   "audience_pattern is checked when named",
		policy: "issuer: " + testIssuer + "\nsubject: s\naudience_pattern: aud-[a-c]\n",
		tests: `
tests:
- {name: matching, expect: allow, token: {issuer: ` + testIssuer + `, subject: s, audience: [aud-c]}}
- {name: other, expect: deny, token: {issuer: ` + testIssuer + `, subject: s, audience: [aud-d]}}
`,
	}, {
		name:   "an audience against the domain default is refused",
		policy: "issuer: " + testIssuer + "\nsubject: s\n",
		tests: `
tests:
- {name: named, expect: allow, token: {issuer: ` + testIssuer + `, subject: s, audience: [octo-sts.dev]}}
`,
		wantErr: []string{`test "named" names an audience, but the policy sets neither audience nor audience_pattern`},
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tp := compilePolicy(t, tt.policy)
			suite, err := ParseTrustPolicyTests([]byte(tt.tests))
			if err != nil {
				t.Fatalf("ParseTrustPolicyTests() = %v", err)
			}
			err = tp.RunTests(suite)
			if len(tt.wantErr) == 0 {
				if err != nil {
					t.Fatalf("RunTests() = %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("RunTests() = nil, want an error containing %q", tt.wantErr)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("RunTests() = %v, want it to contain %q", err, want)
				}
			}
			if strings.Contains(err.Error(), `"holds"`) {
				t.Errorf("RunTests() = %v, reports a test whose expectation held", err)
			}
		})
	}
}

func TestRunTestsNotCompiled(t *testing.T) {
	tp := &TrustPolicy{Issuer: testIssuer, Subject: "s"}
	suite := &TrustPolicyTests{Tests: []TrustPolicyTest{{Name: "a", Expect: ExpectAllow, Token: TrustPolicyTestToken{Issuer: testIssuer, Subject: "s"}}}}
	if err := tp.RunTests(suite); err == nil || !strings.Contains(err.Error(), "not compiled") {
		t.Errorf("RunTests() = %v, want a not-compiled error", err)
	}
}

// TestRunTestsMatchesCheckToken checks that a test case and the equivalent
// token get the same verdict, so a passing test means token exchange behaves
// as the test says.
func TestRunTestsMatchesCheckToken(t *testing.T) {
	const domain = "octo-sts.dev"
	policies := []string{
		"issuer: " + testIssuer + "\nsubject: repo:org/repo:ref:refs/heads/main\nclaim_pattern:\n  run_attempt: \"1\"\n",
		"issuer_pattern: https://token\\.actions\\.githubusercontent\\.com\nsubject_pattern: repo:org/.*\naudience: aud-a\nclaim_pattern:\n  job_workflow_ref: org/repo/\\.github/workflows/release\\.yaml@refs/heads/main\n",
		"issuer: " + testIssuer + "\nsubject_pattern: .*\nclaim_pattern:\n  sub: repo:org/.*\n  enabled: \"true\"\n",
	}
	tokens := []TrustPolicyTestToken{
		{Issuer: testIssuer, Subject: "repo:org/repo:ref:refs/heads/main", Claims: map[string]any{"run_attempt": "1"}},
		{Issuer: testIssuer, Subject: "repo:org/repo:ref:refs/heads/main", Claims: map[string]any{"run_attempt": "2"}},
		{Issuer: testIssuer, Subject: "repo:org/repo:ref:refs/heads/main", Claims: map[string]any{"run_attempt": float64(1)}},
		{Issuer: testIssuer, Subject: "repo:org/repo:ref:refs/heads/main"},
		{Issuer: testIssuer, Subject: "repo:org/x:ref:refs/heads/dev", Audience: []string{"aud-a"}, Claims: map[string]any{"job_workflow_ref": "org/repo/.github/workflows/release.yaml@refs/heads/main"}},
		{Issuer: testIssuer, Subject: "repo:org/x:ref:refs/heads/dev", Audience: []string{"aud-b"}, Claims: map[string]any{"job_workflow_ref": "org/repo/.github/workflows/release.yaml@refs/heads/main"}},
		{Issuer: testIssuer, Subject: "repo:org/x:ref:refs/heads/dev", Audience: []string{"aud-a"}, Claims: map[string]any{"job_workflow_ref": "org/repo/.github/workflows/other.yaml@refs/heads/main"}},
		{Issuer: testIssuer, Subject: "repo:org/x", Claims: map[string]any{"enabled": true}},
		{Issuer: testIssuer, Subject: "repo:org/x", Claims: map[string]any{"enabled": false}},
		{Issuer: testIssuer, Subject: "repo:evil/x", Claims: map[string]any{"enabled": true}},
		{Issuer: "https://issuer.example.com", Subject: "repo:org/repo:ref:refs/heads/main", Claims: map[string]any{"run_attempt": "1"}},
	}
	for pi, raw := range policies {
		tp := compilePolicy(t, raw)
		for ti, tok := range tokens {
			t.Run(fmt.Sprintf("policy %d token %d", pi, ti), func(t *testing.T) {
				hasAudienceRule := tp.Audience != "" || tp.AudiencePattern != ""
				if len(tok.Audience) == 0 && hasAudienceRule {
					t.Skip("an unnamed audience skips the rule, which a real token cannot do")
				}
				if len(tok.Audience) != 0 && !hasAudienceRule {
					t.Skip("RunTests refuses an audience against the domain default")
				}

				idt := &oidc.IDToken{Issuer: tok.Issuer, Subject: tok.Subject, Audience: tok.Audience}
				if len(idt.Audience) == 0 {
					idt.Audience = []string{domain}
				}
				payload, err := tok.fields().claims()
				if err != nil {
					t.Fatal(err)
				}
				data, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				withClaims(idt, data)
				_, exchangeErr := tp.CheckToken(idt, domain)

				suite := &TrustPolicyTests{Tests: []TrustPolicyTest{{Name: "case", Expect: ExpectAllow, Token: tok}}}
				testErr := tp.RunTests(suite)
				if (exchangeErr == nil) != (testErr == nil) {
					t.Errorf("CheckToken() = %v but RunTests() = %v; the verdicts differ", exchangeErr, testErr)
				}
			})
		}
	}
}

func compilePolicy(t *testing.T, raw string) *TrustPolicy {
	t.Helper()
	tp := &TrustPolicy{}
	if err := yaml.UnmarshalStrict([]byte(raw), tp); err != nil {
		t.Fatalf("parsing policy: %v", err)
	}
	if err := tp.Compile(); err != nil {
		t.Fatalf("Compile() = %v", err)
	}
	return tp
}
