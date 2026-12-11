// Copyright 2024 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package octosts

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/go-github/v88/github"
	"github.com/octo-sts/app/pkg/oidcvalidate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type TrustPolicy struct {
	// Issuer to match against (exact match).
	Issuer string `json:"issuer,omitempty"`
	// Issuer regex pattern to match against.
	IssuerPattern string         `json:"issuer_pattern,omitempty"`
	issuerPattern *regexp.Regexp `json:"-"`

	// Subject to match against (exact match).
	Subject string `json:"subject,omitempty"`
	// Subject regex pattern to match against.
	SubjectPattern string         `json:"subject_pattern,omitempty"`
	subjectPattern *regexp.Regexp `json:"-"`

	// Audience to match against (exact match).
	Audience string `json:"audience,omitempty"`
	// Audience regex pattern to match against.
	AudiencePattern string         `json:"audience_pattern,omitempty"`
	audiencePattern *regexp.Regexp `json:"-"`

	// ClaimPattern is a map of claim names to regex patterns to match against.
	ClaimPattern map[string]string         `json:"claim_pattern,omitempty"`
	claimPattern map[string]*regexp.Regexp `json:"-"`

	// GitHub App installation permissions to request tokens with.
	// See https://docs.github.com/en/rest/apps/apps?apiVersion=2022-11-28#create-an-installation-access-token-for-an-app
	Permissions github.InstallationPermissions `json:"permissions,omitempty"`

	// App pins exchanges to one configured app (name or numeric app ID).
	App string `json:"app,omitempty"`
	// App name regex pattern; exchanges route among matching apps.
	AppPattern string         `json:"app_pattern,omitempty"`
	appPattern *regexp.Regexp `json:"-"`

	isCompiled bool `json:"-"`
}

type OrgTrustPolicy struct {
	TrustPolicy `json:",inline"`

	// CallerRepository scopes the token to the verified GitHub Actions repository_id claim.
	CallerRepository bool `json:"caller_repository,omitempty"`

	// Repositories is an optional scoping of repositories within the organization.
	// If not provided, all repositories available to the GitHub App within the organization
	// are included.
	Repositories []string `json:"repositories,omitempty"`

	// RepositoryIDs scopes the token like Repositories, but by repository ID.
	// IDs survive a rename, and a deleted repository's ID is never reused by
	// a new repository of the same name. At most one of Repositories and
	// RepositoryIDs may be set.
	RepositoryIDs []int64 `json:"repository_ids,omitempty"`
}

// maxRepositoryIDs is the most repositories GitHub lets one installation
// token request name.
const maxRepositoryIDs = 500

// Compile checks the org trust policy for validity, and prepares internal
// state for validating tokens.
func (otp *OrgTrustPolicy) Compile() error {
	if err := otp.TrustPolicy.Compile(); err != nil {
		return err
	}

	// GitHub does not document what a token request naming repositories both
	// ways does, so do not send one.
	if len(otp.Repositories) > 0 && len(otp.RepositoryIDs) > 0 {
		return errors.New("trust policy: only one of repositories or repository_ids can be set, got both")
	}
	if otp.CallerRepository {
		if len(otp.Repositories) > 0 || len(otp.RepositoryIDs) > 0 {
			return errors.New("trust policy: caller_repository cannot be combined with repositories or repository_ids")
		}
		if otp.Issuer == "" {
			return errors.New("trust policy: caller_repository requires an exact issuer, not issuer_pattern")
		}
		if _, ok := otp.ClaimPattern["repository_owner_id"]; !ok {
			return errors.New("trust policy: caller_repository requires a repository_owner_id claim pattern")
		}
	}
	if len(otp.RepositoryIDs) > maxRepositoryIDs {
		return fmt.Errorf("trust policy: repository_ids can list at most %d repositories, got %d", maxRepositoryIDs, len(otp.RepositoryIDs))
	}
	for _, id := range otp.RepositoryIDs {
		if id <= 0 {
			return fmt.Errorf("trust policy: repository_ids must be positive, got %d", id)
		}
	}
	return nil
}

// setCallerRepositoryScope restricts the policy to the caller's repository.
// The token must be verified and pass CheckToken before this method is called.
func (otp *OrgTrustPolicy) setCallerRepositoryScope(token *oidc.IDToken) error {
	if !otp.CallerRepository {
		return errors.New("trust policy: caller_repository is disabled")
	}
	var claims struct {
		RepositoryID string `json:"repository_id"`
	}
	if err := token.Claims(&claims); err != nil {
		return fmt.Errorf("trust policy: decoding repository_id claim: %w", err)
	}
	id, err := strconv.ParseInt(claims.RepositoryID, 10, 64)
	if err != nil || id <= 0 {
		return errors.New("trust policy: repository_id claim must be a positive integer")
	}
	otp.RepositoryIDs = []int64{id}
	return nil
}

// Compile checks the trust policy for validity, and prepares internal state
// for validating tokens.
func (tp *TrustPolicy) Compile() error {
	if tp.isCompiled {
		return errors.New("trust policy: already compiled")
	}

	// Check that we got exactly oneof Issuer[Pattern]
	switch {
	case tp.Issuer != "" && tp.IssuerPattern != "":
		return errors.New("trust policy: only one of issuer or issuer_pattern can be set, got both")
	case tp.Issuer == "" && tp.IssuerPattern == "":
		return errors.New("trust policy: one of issuer or issuer_pattern must be set, got neither")
	case tp.IssuerPattern != "":
		r, err := compileAnchored(tp.IssuerPattern)
		if err != nil {
			return fmt.Errorf("trust policy: invalid issuer_pattern: %w", err)
		}
		tp.issuerPattern = r
	}

	// Check that we got exactly oneof Subject[Pattern]
	switch {
	case tp.Subject != "" && tp.SubjectPattern != "":
		return errors.New("trust policy: only one of subject or subject_pattern can be set, got both")
	case tp.Subject == "" && tp.SubjectPattern == "":
		return errors.New("trust policy: one of subject or subject_pattern must be set, got neither")
	case tp.SubjectPattern != "":
		r, err := compileAnchored(tp.SubjectPattern)
		if err != nil {
			return fmt.Errorf("trust policy: invalid subject_pattern: %w", err)
		}
		tp.subjectPattern = r
	}

	// Check that we got oneof Audience[Pattern] or none.
	switch {
	case tp.Audience != "" && tp.AudiencePattern != "":
		return errors.New("trust policy: only one of audience or audience_pattern can be set, got both")
	case tp.AudiencePattern != "":
		r, err := compileAnchored(tp.AudiencePattern)
		if err != nil {
			return fmt.Errorf("trust policy: invalid audience_pattern: %w", err)
		}
		tp.audiencePattern = r
	}

	// Compile the claim patterns.
	tp.claimPattern = make(map[string]*regexp.Regexp, len(tp.ClaimPattern))
	for k, v := range tp.ClaimPattern {
		r, err := compileAnchored(v)
		if err != nil {
			return fmt.Errorf("error compiling claim_pattern[%q]: %w", k, err)
		}
		tp.claimPattern[k] = r
	}

	// Check that we got oneof App[Pattern] or none.
	switch {
	case tp.App != "" && tp.AppPattern != "":
		return errors.New("trust policy: only one of app or app_pattern can be set, got both")
	case tp.AppPattern != "":
		r, err := compileAnchored(tp.AppPattern)
		if err != nil {
			return err
		}
		tp.appPattern = r
	}

	if err := validatePermissions(tp.Permissions); err != nil {
		return err
	}

	// Mark the trust policy as compiled.
	tp.isCompiled = true
	return nil
}

// PermissionLevels holds every access level GitHub accepts for an installation
// token permission. Not every permission takes every level (workflows is
// write-only, few take admin); GitHub enforces that when minting the token.
var PermissionLevels = []string{"read", "write", "admin"}

// validatePermissions rejects permission values GitHub would never accept,
// such as a "writ" typo, so a check run catches them before token exchange.
func validatePermissions(perms github.InstallationPermissions) error {
	// Round-trip through JSON to get the set fields keyed by their policy names.
	b, err := json.Marshal(perms)
	if err != nil {
		return fmt.Errorf("trust policy: encoding permissions: %w", err)
	}
	var levels map[string]string
	if err := json.Unmarshal(b, &levels); err != nil {
		return fmt.Errorf("trust policy: decoding permissions: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(levels)) {
		if !slices.Contains(PermissionLevels, levels[name]) {
			return fmt.Errorf("trust policy: invalid permission %s: %q (want one of %s)", name, levels[name], strings.Join(PermissionLevels, ", "))
		}
	}
	return nil
}

// CheckToken checks the token against the trust policy.
func (tp *TrustPolicy) CheckToken(token *oidc.IDToken, domain string) (Actor, error) {
	return tp.check(tokenFields{
		issuer:   token.Issuer,
		subject:  token.Subject,
		audience: token.Audience,
		claims: func() (map[string]any, error) {
			claims := make(map[string]any)
			err := token.Claims(&claims)
			return claims, err
		},
	}, domain)
}

// tokenFields holds what a trust policy reads from a token. Token exchange
// and declared policy tests both go through check, so a test case cannot pass
// on a rule the exchange would apply differently.
type tokenFields struct {
	issuer   string
	subject  string
	audience []string
	// skipAudience leaves the audience unchecked. It is set only for a policy
	// test case that names no audience.
	skipAudience bool
	// claims returns every claim in the token. It is called only when the
	// policy has claim patterns.
	claims func() (map[string]any, error)
}

func (tp *TrustPolicy) check(token tokenFields, domain string) (Actor, error) {
	act := Actor{
		Issuer:  token.issuer,
		Subject: token.subject,
		Claims:  make([]Claim, 0, len(tp.claimPattern)),
	}
	if !tp.isCompiled {
		return act, status.Errorf(codes.Internal, "trust policy: not compiled")
	}

	// Validate critical token fields
	if !oidcvalidate.IsValidIssuer(token.issuer) {
		return act, status.Errorf(codes.InvalidArgument, "invalid issuer in token")
	}
	if !oidcvalidate.IsValidSubject(token.subject) {
		return act, status.Errorf(codes.InvalidArgument, "invalid subject in token")
	}
	for _, aud := range token.audience {
		if !oidcvalidate.IsValidAudience(aud) {
			return act, status.Errorf(codes.InvalidArgument, "invalid audience in token")
		}
	}

	// Check the issuer.
	switch {
	case tp.issuerPattern != nil:
		if !tp.issuerPattern.MatchString(token.issuer) {
			return act, status.Errorf(codes.PermissionDenied, "trust policy: issuer %q did not match pattern %q", token.issuer, tp.IssuerPattern)
		}

	case tp.Issuer != "":
		if token.issuer != tp.Issuer {
			return act, status.Errorf(codes.PermissionDenied, "trust policy: issuer %q did not match %q", token.issuer, tp.Issuer)
		}

	default:
		// Shouldn't be possible for compiled policies (defense in depth).
		return act, status.Errorf(codes.Internal, "trust policy: no issuer or issuer_pattern set")
	}

	// Check the subject.
	switch {
	case tp.subjectPattern != nil:
		if !tp.subjectPattern.MatchString(token.subject) {
			return act, status.Errorf(codes.PermissionDenied, "trust policy: subject %q did not match pattern %q", token.subject, tp.SubjectPattern)
		}

	case tp.Subject != "":
		if token.subject != tp.Subject {
			return act, status.Errorf(codes.PermissionDenied, "trust policy: subject %q did not match %q", token.subject, tp.Subject)
		}

	default:
		// Shouldn't be possible for compiled policies (defense in depth).
		return act, status.Errorf(codes.Internal, "trust policy: no subject or subject_pattern set")
	}

	// Check the audience.
	switch {
	case token.skipAudience:

	case tp.audiencePattern != nil:
		// Check that the audience pattern matches at least one of the token's audiences.
		found := slices.ContainsFunc(token.audience, tp.audiencePattern.MatchString)
		if !found {
			return act, status.Errorf(codes.PermissionDenied, "trust policy: audience_pattern %q did not match any of %q", tp.AudiencePattern, token.audience)
		}

	case tp.Audience != "":
		if !slices.Contains(token.audience, tp.Audience) {
			return act, status.Errorf(codes.PermissionDenied, "trust policy: audience %q did not match any of %q", tp.Audience, token.audience)
		}

	default:
		// If `audience` or `audience_pattern` is not provided, we fall back to the domain.
		if !slices.Contains(token.audience, domain) {
			return act, status.Errorf(codes.PermissionDenied, "trust policy: audience %q did not match any of %q", domain, token.audience)
		}
	}

	// Check the claims.
	if len(tp.claimPattern) != 0 {
		customClaims, err := token.claims()
		if err != nil {
			return act, err
		}
		for k, v := range tp.claimPattern {
			raw, ok := customClaims[k]
			if !ok {
				return act, status.Errorf(codes.PermissionDenied, "trust policy: expected claim %q not found in token", k)
			}

			// Convert bool claims into a string
			boolVal, ok := raw.(bool)
			if ok {
				raw = "false"
				if boolVal {
					raw = "true"
				}
			}
			val, ok := raw.(string)
			if !ok {
				return act, status.Errorf(codes.PermissionDenied, "trust policy: expected claim %q not a string", k)
			}
			act.Claims = append(act.Claims, Claim{
				Name:  k,
				Value: val,
			})
			if !v.MatchString(val) {
				return act, status.Errorf(codes.PermissionDenied, "trust policy: claim %q did not match %q", k, v)
			}
		}
	}

	return act, nil
}
