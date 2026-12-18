// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package octosts

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/octo-sts/app/pkg/oidcvalidate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/yaml"
)

// maxTrustPolicyTests bounds the work one test file can ask a check run for.
const maxTrustPolicyTests = 200

// Expected outcomes of a trust policy test.
const (
	ExpectAllow = "allow"
	ExpectDeny  = "deny"
)

// TrustPolicyTests is the content of a {name}.sts.test.yaml file: tokens that
// the trust policy in {name}.sts.yaml must accept or refuse.
type TrustPolicyTests struct {
	// Tests lists the cases. At least one is required.
	Tests []TrustPolicyTest `json:"tests"`
}

// TrustPolicyTest is one token and whether the trust policy must accept it.
type TrustPolicyTest struct {
	// Name identifies the case in the check run. Names must be unique.
	Name string `json:"name"`

	// Token is the token to check against the policy.
	Token TrustPolicyTestToken `json:"token"`

	// Expect is "allow" when the policy must accept the token and "deny" when
	// it must refuse it.
	Expect string `json:"expect" jsonschema:"enum=allow,enum=deny"`
}

// TrustPolicyTestToken describes the claims of an OIDC token.
type TrustPolicyTestToken struct {
	// Issuer is the token's iss claim.
	Issuer string `json:"issuer"`

	// Subject is the token's sub claim.
	Subject string `json:"subject"`

	// Audience is the token's aud claim. When it is omitted the policy's
	// audience rule is not checked.
	Audience []string `json:"audience,omitempty"`

	// Claims holds the token's other claims, as the provider sends them. Quote
	// a value the provider sends as a string: a claim_pattern refuses a number.
	Claims map[string]any `json:"claims,omitempty"`
}

// ParseTrustPolicyTests unmarshals and checks the contents of a test file.
func ParseTrustPolicyTests(raw []byte) (*TrustPolicyTests, error) {
	var tests TrustPolicyTests
	if err := yaml.UnmarshalStrict(raw, &tests); err != nil {
		return nil, fmt.Errorf("parsing trust policy tests: %w", err)
	}
	if len(tests.Tests) == 0 {
		return nil, errors.New("trust policy tests: no tests")
	}
	if len(tests.Tests) > maxTrustPolicyTests {
		return nil, fmt.Errorf("trust policy tests: at most %d tests are allowed, got %d", maxTrustPolicyTests, len(tests.Tests))
	}
	seen := make(map[string]struct{}, len(tests.Tests))
	for i, tc := range tests.Tests {
		if tc.Name == "" {
			return nil, fmt.Errorf("trust policy tests: test %d has no name", i+1)
		}
		if _, dup := seen[tc.Name]; dup {
			return nil, fmt.Errorf("trust policy tests: test name %q is used twice", tc.Name)
		}
		seen[tc.Name] = struct{}{}
		if tc.Expect != ExpectAllow && tc.Expect != ExpectDeny {
			return nil, fmt.Errorf("trust policy tests: test %q: expect must be %q or %q, got %q", tc.Name, ExpectAllow, ExpectDeny, tc.Expect)
		}
		if err := tc.Token.validate(); err != nil {
			return nil, fmt.Errorf("trust policy tests: test %q: %w", tc.Name, err)
		}
	}
	return &tests, nil
}

// validate refuses a token that token exchange would reject before it reaches
// the trust policy, so that a denied case is always a verdict of the policy.
func (t TrustPolicyTestToken) validate() error {
	if !oidcvalidate.IsValidIssuer(t.Issuer) {
		return fmt.Errorf("invalid issuer %q", t.Issuer)
	}
	if !oidcvalidate.IsValidSubject(t.Subject) {
		return fmt.Errorf("invalid subject %q", t.Subject)
	}
	for _, aud := range t.Audience {
		if !oidcvalidate.IsValidAudience(aud) {
			return fmt.Errorf("invalid audience %q", aud)
		}
	}
	for _, reserved := range []struct{ claim, field string }{
		{"iss", "issuer"},
		{"sub", "subject"},
		{"aud", "audience"},
	} {
		if _, ok := t.Claims[reserved.claim]; ok {
			return fmt.Errorf("set the %s claim with the token's %s field", reserved.claim, reserved.field)
		}
	}
	return nil
}

// fields builds the token the policy checks. The claims include iss, sub and
// aud, as a real token's payload does, so a claim_pattern on them behaves the
// same way in a test.
func (t TrustPolicyTestToken) fields() tokenFields {
	return tokenFields{
		issuer:       t.Issuer,
		subject:      t.Subject,
		audience:     t.Audience,
		skipAudience: len(t.Audience) == 0,
		claims: func() (map[string]any, error) {
			claims := maps.Clone(t.Claims)
			if claims == nil {
				claims = make(map[string]any, 3)
			}
			claims["iss"] = t.Issuer
			claims["sub"] = t.Subject
			switch len(t.Audience) {
			case 0:
			case 1:
				claims["aud"] = t.Audience[0]
			default:
				aud := make([]any, 0, len(t.Audience))
				for _, a := range t.Audience {
					aud = append(aud, a)
				}
				claims["aud"] = aud
			}
			return claims, nil
		},
	}
}

// RunTests checks every test against the compiled policy and returns an error
// that lists each test whose outcome differs from its expectation.
//
// A test covers the policy's issuer, subject, audience and claim_pattern rules,
// the checks token exchange applies to the token itself. It does not cover the
// organization's trusted issuers, the deployment's issuer restrictions or app
// selection, which depend on where the policy is served rather than on the
// policy.
func (tp *TrustPolicy) RunTests(tests *TrustPolicyTests) error {
	if !tp.isCompiled {
		return errors.New("trust policy: not compiled")
	}
	if tp.Audience == "" && tp.AudiencePattern == "" {
		// The policy then accepts the deployment's domain as its audience,
		// which the policy file does not name.
		for _, tc := range tests.Tests {
			if len(tc.Token.Audience) != 0 {
				return fmt.Errorf("trust policy tests: test %q names an audience, but the policy sets neither audience nor audience_pattern and so accepts the octo-sts domain it is served from; omit the audience", tc.Name)
			}
		}
	}

	var failures []string
	for _, tc := range tests.Tests {
		_, err := tp.check(tc.Token.fields(), "")
		switch {
		case err == nil && tc.Expect == ExpectDeny:
			failures = append(failures, fmt.Sprintf("test %q: expected deny, but the policy accepts the token", tc.Name))
		case err != nil && tc.Expect == ExpectAllow:
			failures = append(failures, fmt.Sprintf("test %q: expected allow, but the policy refuses the token: %s", tc.Name, reason(err)))
		}
	}
	if len(failures) == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d trust policy tests failed:\n%s", len(failures), len(tests.Tests), strings.Join(failures, "\n"))
}

// reason returns an error's message without the gRPC status prefix.
func reason(err error) string {
	if s, ok := status.FromError(err); ok && s.Code() != codes.OK {
		return s.Message()
	}
	return err.Error()
}
