// Copyright 2024 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package octosts

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httputil"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/cenkalti/backoff/v5"
	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/go-github/v88/github"
	lru "github.com/hashicorp/golang-lru/v2"
	expirablelru "github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/yaml"

	apiauth "chainguard.dev/sdk/auth"
	pboidc "chainguard.dev/sdk/proto/platform/oidc/v1"
	"github.com/chainguard-dev/clog"
	"github.com/octo-sts/app/pkg/ghinstall"
	"github.com/octo-sts/app/pkg/ghtransport"
	"github.com/octo-sts/app/pkg/oidcvalidate"
	"github.com/octo-sts/app/pkg/provider"
	"github.com/octo-sts/app/pkg/routekey"
	"github.com/octo-sts/app/pkg/stickystore"
)

const (
	retryDelay = 10 * time.Millisecond
	maxRetry   = 3
	// maxInheritedRateLimitRejoins bounds how many times a policy-read waiter
	// re-reads on its own installation after inheriting another
	// installation's rate limit from a shared flight.
	maxInheritedRateLimitRejoins = 3
	negativeCacheConst           = ""
)

// NewSecurityTokenServiceServer creates an STS that exchanges OIDC tokens for
// GitHub installation tokens. router selects the per-org app pool; sticky (may
// be nil) persists checks:write routing for check-run ownership across all
// pools (installation IDs are globally unique within GitHub). Trust policies
// and org allowlists are read from GitHub unless WithPolicySource says
// otherwise.
func NewSecurityTokenServiceServer(router *ghinstall.OrgRouter, sticky stickystore.Store, apps AppSet, ceclient cloudevents.Client, domain string, metrics bool, baseURL string, orgPolicyRepo string, policyDir string, allowedIssuers []string, requireAppPin bool, orgPolicyOnly bool, opts ...Option) pboidc.SecurityTokenServiceServer {
	s := &sts{
		router:         router,
		sticky:         sticky,
		apps:           apps,
		ceclient:       ceclient,
		domain:         domain,
		metrics:        metrics,
		baseURL:        baseURL,
		orgPolicyRepo:  orgPolicyRepo,
		policyDir:      policyDir,
		allowedIssuers: allowedIssuers,
		requireAppPin:  requireAppPin,
		orgPolicyOnly:  orgPolicyOnly,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// defaultPolicyCacheSize is the trust-policy LRU capacity when
// OCTOSTS_POLICY_CACHE_SIZE is unset. The stale companion uses the same
// size so a rate-limited re-read can still fall back to a policy the hot
// cache held. The TTL stays 5 minutes; other caches are defined relative
// to it.
const defaultPolicyCacheSize = 200

var trustPolicies = expirablelru.NewLRU[cacheTrustPolicyKey, string](defaultPolicyCacheSize, nil, time.Minute*5)
var staleTrustPolicies = expirablelru.NewLRU[cacheTrustPolicyKey, string](defaultPolicyCacheSize, nil, time.Hour)

// ConfigurePolicyCache resizes the trust-policy cache and its stale
// companion. Their TTLs are unchanged. size must be positive. Call once
// at startup, before serving; it is not safe to call concurrently with
// exchanges.
func ConfigurePolicyCache(size int) error {
	if size <= 0 {
		return fmt.Errorf("policy cache size must be positive, got %d", size)
	}
	trustPolicies.Resize(size)
	staleTrustPolicies.Resize(size)
	return nil
}

// policyReadFlight collapses concurrent cache misses for the same policy key
// into one GitHub read. The caches above are package-level, so the flight is
// too: a per-server group would let two servers in one process race on them.
var policyReadFlight singleflight.Group

// policyReadTimeout bounds a shared read. The read outlives a caller that
// stops waiting, but must not keep an installation token or a GitHub request
// alive indefinitely. It is a var so tests can shorten it.
var policyReadTimeout = 30 * time.Second

// notFoundRereadDelays are the waits before each re-read of a trust policy
// that GitHub reported missing. GitHub can answer 404 for a second or two
// after an installation token is minted, so a single 404 must not seed the
// negative cache: that fails every exchange for the identity for the cache's
// 5 minutes (#1866). This applies whether or not the policy was read before,
// since a new instance or an evicted entry has no stale copy to go by.
//
// Two re-reads keep the cost of a policy that really is missing (a typo, or a
// caller trying names) to two extra contents reads on the same token, once
// per negative-cache TTL. The total wait, about 4s, stays well inside
// policyReadTimeout. A policy that is really gone still fails closed, after
// the last re-read. It is a var so tests can shorten it.
var notFoundRereadDelays = []time.Duration{
	time.Second,
	3 * time.Second,
}

// notFoundRereadTotal counts 404s on a trust policy read by how re-reading
// them ended: "recovered" (a re-read found the policy), "not_found" (every
// re-read was a 404) or "error" (a re-read failed another way, or the read's
// deadline passed). known is "true" when the policy was read within the last
// hour (it was still in staleTrustPolicies), so recovered with known="false"
// shows how often a cold read hits GitHub's lag.
var notFoundRereadTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "octosts_trust_policy_not_found_reread_total",
	Help: "GitHub 404s for a trust policy, by the outcome of re-reading it and whether it was read within the last hour.",
}, []string{"outcome", "known"})

// stickyStoreErrorsTotal counts sticky store failures by operation ("get" or
// "put"). A get error fails a checks:write exchange closed, and a put error
// leaves the next exchange for that key with no mapping to follow.
var stickyStoreErrorsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "octosts_sticky_store_errors_total",
	Help: "Sticky store errors on checks:write exchanges, by operation.",
}, []string{"op"})

// A shared read can hit policyReadTimeout after minting its short-lived token.
// Give revocation its own small budget instead of using the expired read context.
const policyReadRevokeTimeout = 2 * time.Second

// forbiddenPolicyTTL is deliberately short so a permission fix (an installation
// regaining contents:read, an IP allowlist edit) is picked up within a minute.
const forbiddenPolicyTTL = time.Minute

// forbiddenPolicies caches trust policy reads that returned a permission 403 so a
// persistently misconfigured org stops re-probing GitHub (mint, read, revoke) on
// every exchange. It is kept separate from the trustPolicies 404 negative cache
// because a 403 must surface as PermissionDenied, not NotFound, and expires
// faster than the 5-minute policy cache so a fixed permission recovers quickly.
var forbiddenPolicies = expirablelru.NewLRU[cacheTrustPolicyKey, struct{}](200, nil, forbiddenPolicyTTL)

// Pin confirmation caches share one size and TTL. The TTL is deliberately
// shorter than ghinstall's 5-minute negative-cache TTL so that
// install-then-retry recovers within a minute. Unchanged observations reuse
// confirmations until expiry; newly observed installations trigger a refresh.
const (
	pinCacheSize  = 256
	pinConfirmTTL = time.Minute
)

// pinMisses throttles repeated GetAllFresh confirmations of app-pin misses,
// which bypass the negative install cache and hit GitHub's API.
var pinMisses = expirablelru.NewLRU[string, struct{}](pinCacheSize, nil, pinConfirmTTL)

// pinConfirmTimeout bounds a shared pin-miss confirmation walk once its
// leader detaches from the triggering request's cancellation.
const pinConfirmTimeout = 30 * time.Second

// AppSet is the configured GitHub App directory used to resolve trust policy
// app pins. Names maps app_name to app ID for named apps; IDs holds every
// configured app ID (named or not) that a numeric pin may select.
type AppSet struct {
	Names map[string]int64
	IDs   map[int64]bool
}

type sts struct {
	pboidc.UnimplementedSecurityTokenServiceServer

	router        *ghinstall.OrgRouter
	sticky        stickystore.Store
	apps          AppSet
	ceclient      cloudevents.Client
	domain        string
	metrics       bool
	baseURL       string
	orgPolicyRepo string
	// policyDir is the directory, relative to the repository root, holding
	// trust policies and the org trusted-issuer allowlist. Empty means
	// DefaultPolicyDir.
	policyDir string

	// allowedIssuers, when non-empty, confines OIDC discovery to these
	// issuers. Empty means any issuer the trust policies allow.
	allowedIssuers []string

	// requireAppPin rejects trust policies without app or app_pattern.
	requireAppPin bool

	// orgPolicyOnly refuses scopes that would read a repository trust policy.
	orgPolicyOnly bool

	// policies is where trust policies and org allowlists are read from.
	// nil means GitHub; use policySource rather than reading it directly.
	policies PolicySource

	// orgIssuerFlight collapses concurrent org-allowlist lookups for the same
	// owner into one enumeration. Its zero value is ready to use.
	orgIssuerFlight singleflight.Group

	// pinFreshFlight collapses concurrent pin-miss confirmation walks for the
	// same owner into one GetAllFresh. Its zero value is ready to use.
	pinFreshFlight singleflight.Group

	// pinCandidates caches confirmed candidate sets within this
	// service, so their transports cannot cross service configurations. It is
	// initialized lazily for callers that need a fresh confirmation.
	pinCandidatesOnce sync.Once
	pinCandidates     *expirablelru.LRU[string, pinCandidateSnapshot]
}

// issuerAllowed reports whether issuer may be used for OIDC discovery. An
// empty allowlist permits any issuer, preserving the behaviour of deployments
// that have not set one.
//
// Matching is exact, as it is for the org-level issuers list.
func (s *sts) issuerAllowed(issuer string) bool {
	return len(s.allowedIssuers) == 0 || slices.Contains(s.allowedIssuers, issuer)
}

// pinFallbacks rotates non-checks:write pattern picks while quota data is
// incomplete, mirroring roundRobin's cold-start counter. One counter per
// (owner, eligible set) so unrelated pins cannot phase-lock each other;
// bounded like the other pin caches — eviction merely restarts a rotation.
var pinFallbacks, _ = lru.New[string, *atomic.Uint64](pinCacheSize)

func (s *sts) policyRepo() string {
	if s.orgPolicyRepo != "" {
		return s.orgPolicyRepo
	}
	return ".github"
}

func (s *sts) policyDirectory() string {
	if s.policyDir != "" {
		return s.policyDir
	}
	return DefaultPolicyDir
}

// managerFor returns the installation manager for owner's app pool. The
// error, when non-nil, is a terminal gRPC status (NotFound for an org with
// no configured apps).
func (s *sts) managerFor(owner string) (ghinstall.Manager, error) {
	pool, err := s.router.GetPool(owner)
	if err != nil {
		return nil, err
	}
	return pool.M, nil
}

type cacheTrustPolicyKey struct {
	owner    string
	repo     string
	identity string
}

// Exchange implements pboidc.SecurityTokenServiceServer
func (s *sts) Exchange(ctx context.Context, request *pboidc.ExchangeRequest) (_ *pboidc.RawToken, err error) {
	clog.FromContext(ctx).Infof("exchange request: %#v", request.GetIdentity())

	scopes := request.GetScopes()
	var requestScope string
	switch len(scopes) {
	case 0:
		// TODO: remove this once we upgrade the action and we can make sure we are in sync with the new way
		clog.FromContext(ctx).Info("scopes not provided, fallback to scope")
		requestScope = request.GetScope() //nolint: staticcheck
	case 1:
		clog.FromContext(ctx).Infof("got scopes: %v", scopes)
		requestScope = scopes[0]
	default:
		clog.FromContext(ctx).Infof("got more than one scope: %v", scopes)
		return nil, status.Error(codes.InvalidArgument, "multiple scopes not supported")
	}

	e := Event{
		Scope:     requestScope,
		Identity:  request.GetIdentity(),
		Time:      time.Now(),
		UserAgent: extractUserAgent(ctx),
	}

	if s.metrics && s.ceclient != nil {
		defer func() {
			event := cloudevents.NewEvent()
			event.SetType("dev.octo-sts.exchange")
			event.SetSubject(fmt.Sprintf("%s/%s", requestScope, request.GetIdentity()))
			event.SetSource(fmt.Sprintf("https://%s", s.domain))
			if err != nil && e.Error == "" {
				e.Error = err.Error()
			}
			if err := event.SetData(cloudevents.ApplicationJSON, e); err != nil {
				clog.FromContext(ctx).Infof("Failed to encode event payload: %v", err)
				return
			}
			rctx := cloudevents.ContextWithRetriesExponentialBackoff(context.WithoutCancel(ctx), retryDelay, maxRetry)
			if ceresult := s.ceclient.Send(rctx, event); cloudevents.IsUndelivered(ceresult) || cloudevents.IsNACK(ceresult) {
				clog.FromContext(ctx).Errorf("Failed to deliver event: %v", ceresult)
			}
		}()
	}

	// Extract the incoming bearer token.
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no metadata found")
	}
	auth := md.Get("authorization")
	if len(auth) != 1 {
		return nil, status.Error(codes.Unauthenticated, "expected exactly one authorization header")
	}
	bearer := strings.TrimPrefix(auth[0], "Bearer ")

	// Validate the Bearer token.
	issuer, err := apiauth.ExtractIssuer(bearer)
	if err != nil {
		clog.FromContext(ctx).Debugf("invalid bearer token: %v", err)
		return nil, status.Error(codes.InvalidArgument, "invalid bearer token")
	}

	// Validate issuer format
	if !oidcvalidate.IsValidIssuer(issuer) {
		return nil, status.Error(codes.InvalidArgument, "invalid issuer format")
	}

	// Confine discovery to issuers the operator named, if any. The bearer
	// token is still unverified here and names its own issuer, so without
	// this the caller chooses the host the next line connects to.
	if !s.issuerAllowed(issuer) {
		clog.FromContext(ctx).Warnf("issuer not permitted by OCTOSTS_ALLOWED_ISSUERS: %q", issuer)
		return nil, status.Error(codes.InvalidArgument, "issuer is not allowed")
	}

	// Fetch the provider from the cache or create a new one and add to the cache
	p, err := provider.Get(ctx, issuer)
	if err != nil {
		clog.FromContext(ctx).Debugf("unable to fetch or create the provider: %v", err)
		return nil, status.Error(codes.InvalidArgument, "unable to fetch or create the provider")
	}

	verifier := p.Verifier(&oidc.Config{
		// The audience is verified later on by the trust policy.
		SkipClientIDCheck: true,
	})
	tok, err := verifier.Verify(ctx, bearer)
	if err != nil {
		clog.FromContext(ctx).Debugf("unable to validate token: %v", err)
		return nil, status.Error(codes.Unauthenticated, "unable to verify bearer token")
	}
	// This is typically overwritten below, but we populate this here to enrich
	// certain error paths with the issuer and subject.
	e.Actor = Actor{
		Issuer:  tok.Issuer,
		Subject: tok.Subject,
	}

	// Request validation.
	if requestScope == "" {
		return nil, status.Error(codes.InvalidArgument, "scope must be provided")
	}
	if request.GetIdentity() == "" {
		return nil, status.Error(codes.InvalidArgument, "identity must be provided")
	}
	// The identity is interpolated into the policy path, so restrict it to a
	// single path segment. Otherwise a value with "/" resolves to a nested file
	// the webhook glob never validates, and ".."/"." could traverse the repo.
	if !oidcvalidate.IsValidIdentity(request.GetIdentity()) {
		return nil, status.Error(codes.InvalidArgument, "identity must be a single path segment")
	}

	// Check the token against the federation rules. The trust policy may live
	// in a private repo, so the detailed reason (which names the policy's
	// patterns) goes to the log and the event, never to the caller.
	authorize := func(tp *OrgTrustPolicy) error {
		clog.FromContext(ctx).Infof("trust policy: %#v", tp)
		var cerr error
		e.Actor, cerr = tp.CheckToken(tok, s.domain)
		if cerr != nil {
			clog.FromContext(ctx).Warnf("token does not match trust policy: %v", cerr)
			e.Error = cerr.Error()
			return status.Error(codes.PermissionDenied, "token does not match trust policy")
		}
		if tp.CallerRepository {
			if cerr := tp.setCallerRepositoryScope(tok); cerr != nil {
				clog.FromContext(ctx).Warnf("invalid caller repository claim: %v", cerr)
				e.Error = cerr.Error()
				return status.Error(codes.PermissionDenied, "caller repository claim is invalid")
			}
		}
		return nil
	}

	var base *ghinstallation.AppsTransport
	base, e.InstallationID, e.TrustPolicy, e.IssuerAllowlist, err = s.lookupInstallAndTrustPolicy(ctx, requestScope, request.GetIdentity(), tok.Subject, issuer, authorize)
	if err != nil {
		return nil, err
	}

	// Synthesize a token for the requested scope and permissions based on the
	// trust policy.
	mint := func(base *ghinstallation.AppsTransport, install int64) (string, error) {
		return mintInstallationToken(ctx, base, install, e.TrustPolicy)
	}
	token, err := mint(base, e.InstallationID)
	if isRefusedMint(err) {
		if id, rToken, ok := s.repointSticky(ctx, requestScope, request.GetIdentity(), tok.Subject, &e.TrustPolicy.TrustPolicy, e.InstallationID, mint); ok {
			closeMintBody(err)
			e.InstallationID, token, err = id, rToken, nil
		}
	}
	if err != nil {
		owner := path.Dir(requestScope)
		if owner == "." {
			owner = path.Base(requestScope)
		}
		if isForbiddenMint(ctx, owner, err) {
			return nil, forbiddenStatus(owner)
		}
		var herr *ghinstallation.HTTPError
		if errors.As(err, &herr) && herr.Response != nil {
			// Github returns a 422 response when something is off, and the
			// transport surfaces a not useful error message, but Github
			// actually has a pretty reasonable error message in the response
			// body typically, so extract that.
			if herr.Response.StatusCode == http.StatusUnprocessableEntity {
				if body, err := io.ReadAll(herr.Response.Body); err == nil {
					clog.FromContext(ctx).Debugf("token exchange failure (StatusUnprocessableEntity): %s", body)
					return nil, status.Error(codes.PermissionDenied, "token exchange failure (StatusUnprocessableEntity)")
				}
			} else if herr.Response.Body != nil {
				body, err := httputil.DumpResponse(herr.Response, true)
				if err == nil {
					clog.FromContext(ctx).Warn("token exchange failure, redacting body in logs")
					// Log the response body in debug mode only, as it may contain sensitive information.
					clog.FromContext(ctx).Debugf("token exchange failure: %s", body)
				}
			}
		} else {
			clog.FromContext(ctx).Debugf("token exchange failure: %v", err)
			clog.FromContext(ctx).Warn("token exchange failure, redacting error in logs")
		}
		clog.FromContext(ctx).Debugf("failed to get token: %v", err)
		return nil, status.Error(codes.Internal, "failed to get token")
	}

	// Compute the SHA256 hash of the token and store the hex-encoded value into e.TokenSHA256
	hash := sha256.Sum256([]byte(token))
	e.TokenSHA256 = hex.EncodeToString(hash[:])

	return &pboidc.RawToken{
		Token: token,
	}, nil
}

// mintInstallationToken sends the validated policy's permissions using the
// existing App transport for signing and metrics. The go-github type used by
// ghinstallation's InstallationTokenOptions cannot yet encode code_quality.
func mintInstallationToken(ctx context.Context, base *ghinstallation.AppsTransport, install int64, tp *OrgTrustPolicy) (string, error) {
	body, err := json.Marshal(struct {
		Repositories  []string                `json:"repositories,omitempty"`
		RepositoryIDs []int64                 `json:"repository_ids,omitempty"`
		Permissions   InstallationPermissions `json:"permissions"`
	}{
		Repositories:  tp.Repositories,
		RepositoryIDs: tp.RepositoryIDs,
		Permissions:   tp.Permissions,
	})
	if err != nil {
		return "", fmt.Errorf("encode installation token parameters: %w", err)
	}

	ctx = ghtransport.EnrichContext(ctx, base.AppID(), install)
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", strings.TrimRight(base.BaseURL, "/"), install)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("create installation token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := base.RoundTrip(req)
	if err != nil {
		return "", &ghinstallation.HTTPError{Message: "request installation token: " + err.Error(), RootCause: err, Response: resp, InstallationID: install}
	}
	if resp.StatusCode/100 != 2 {
		return "", &ghinstallation.HTTPError{Message: "request installation token: " + resp.Status, Response: resp, InstallationID: install}
	}
	defer resp.Body.Close()

	var token github.InstallationToken
	if err := json.NewDecoder(resp.Body).Decode(&token); err != nil {
		return "", fmt.Errorf("decode installation token: %w", err)
	}
	return token.GetToken(), nil
}

// hasChecksWrite reports whether the given permissions include checks:write.
func hasChecksWrite(perms InstallationPermissions) bool {
	return perms.Checks != nil && *perms.Checks == "write"
}

// getExchangeInstall picks the installation for the token exchange, in
// precedence order: the policy's app pin, the persisted sticky installation
// for checks:write policies, then the installation that read the policy.
func (s *sts) getExchangeInstall(ctx context.Context, pool *ghinstall.OrgPool, owner, scope, identity, subject string, tp *TrustPolicy, readAtr *ghinstallation.AppsTransport, readID int64) (*ghinstallation.AppsTransport, int64, error) {
	eligible, err := s.eligibleApps(pool, owner, tp)
	if err != nil {
		return nil, 0, err
	}
	checksWrite := hasChecksWrite(tp.Permissions)
	if eligible != nil {
		return s.getPinnedInstall(ctx, pool, owner, scope, identity, subject, checksWrite, eligible)
	}

	if s.sticky == nil || !checksWrite {
		return readAtr, readID, nil
	}

	key := routekey.Key(scope, identity, subject)
	cachedID, ok, err := s.sticky.Get(ctx, key)
	if err != nil {
		return nil, 0, stickyGetFailed(ctx, key, err)
	}
	if ok {
		atr, id, err := pool.M.GetByInstallation(ctx, owner, cachedID)
		if err == nil {
			return atr, id, nil
		}
		clog.FromContext(ctx).Infof("sticky install %d no longer valid for %s, reassigning", cachedID, owner)
	}

	atr, id, err := pool.M.Get(ctx, owner, scope, identity)
	if err != nil {
		return nil, 0, err
	}

	s.putSticky(ctx, key, id, scope, identity, subject)
	return atr, id, nil
}

// putSticky persists a sticky mapping, warning instead of failing on error.
// The exchange already has its installation, so failing it would not help;
// the next exchange for key finds no mapping and picks again.
func (s *sts) putSticky(ctx context.Context, key string, id int64, scope, identity, subject string) {
	if err := s.sticky.Put(ctx, key, id, scope, identity, subject); err != nil {
		stickyStoreErrorsTotal.WithLabelValues("put").Inc()
		clog.FromContext(ctx).Warnf("stickystore: Put failed for key %s: %v", key, err)
	}
}

// isRefusedMint reports whether GitHub refused the installation token because
// the installation cannot see a repository the token is for. A repository that
// does not exist gets the same answer. Other 422s (a permission the App lacks)
// do not count, and neither does a rate limit.
//
// The message is the only thing that tells these 422s apart, so the body is
// read here and put back for the caller's own error handling.
func isRefusedMint(err error) bool {
	var herr *ghinstallation.HTTPError
	if !errors.As(err, &herr) || herr.Response == nil || herr.Response.Body == nil ||
		herr.Response.StatusCode != http.StatusUnprocessableEntity || isMintRateLimit(herr.Response) {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(herr.Response.Body, 4096))
	_ = herr.Response.Body.Close()
	herr.Response.Body = io.NopCloser(bytes.NewReader(body))
	return bytes.Contains(body, []byte("not accessible")) && !isSecondaryLimitBody(body)
}

// isTransientMint reports whether a failed mint might succeed on retry: no
// response, a 5xx, or a rate limit. Any other 4xx is specific to that
// installation (suspended, a permission its App lacks).
func isTransientMint(err error) bool {
	var herr *ghinstallation.HTTPError
	if !errors.As(err, &herr) || herr.Response == nil {
		return true
	}
	resp := herr.Response
	if resp.StatusCode >= 500 || isMintRateLimit(resp) {
		return true
	}
	if resp.Body == nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return isSecondaryLimitBody(body)
}

// closeMintBody closes the response body of a failed mint, which
// ghinstallation leaves open on non-2xx responses.
func closeMintBody(err error) {
	var herr *ghinstallation.HTTPError
	if errors.As(err, &herr) && herr.Response != nil && herr.Response.Body != nil {
		_ = herr.Response.Body.Close()
	}
}

// repointMisses remembers route keys for which no installation could mint the
// token, so a caller retrying in a loop does not repeat the walk each time.
var repointMisses = expirablelru.NewLRU[string, struct{}](4096, nil, time.Minute)

// repointSticky handles a checks:write exchange whose sticky installation was
// refused a token: left alone, the mapping sends every later exchange for the
// key into the same refusal. It mints on the pool's other installations and
// moves the mapping to the first that succeeds. The walk is not capped, since
// a cap would leave an installation late in a large pool out of reach; a walk
// in which no installation minted is not repeated for a minute instead. An
// installation that fails for good is passed over; one a retry might mint on
// ends the walk.
//
// The mapping is not dropped for a fresh pick instead, because the pick can
// return the refused installation again: it has quota data from its other
// requests, and the round-robin counter advances by a fixed step per exchange.
// When no installation mints, the refusal is not specific to one (a
// repository that does not exist), and the mapping stays.
//
// Pinned policies are left out: their checks:write pick is a hash of the
// route key, with or without a mapping.
func (s *sts) repointSticky(ctx context.Context, scope, identity, subject string, tp *TrustPolicy, refused int64, mint func(*ghinstallation.AppsTransport, int64) (string, error)) (int64, string, bool) {
	if s.sticky == nil || !hasChecksWrite(tp.Permissions) || tp.App != "" || tp.appPattern != nil {
		return 0, "", false
	}
	owner := path.Dir(scope)
	if owner == "." {
		owner = path.Base(scope)
	}
	pool, err := s.router.GetPool(owner)
	if err != nil {
		return 0, "", false
	}
	key := routekey.Key(scope, identity, subject)
	if _, ok := repointMisses.Get(key); ok {
		return 0, "", false
	}
	// A mapping another exchange has moved in the meantime is left alone.
	if id, ok, err := s.sticky.Get(ctx, key); err != nil {
		stickyStoreErrorsTotal.WithLabelValues("get").Inc()
		clog.FromContext(ctx).Warnf("stickystore: Get failed for key %s: %v", key, err)
		return 0, "", false
	} else if ok && id != refused {
		return 0, "", false
	}

	// A partial list is still worth trying.
	installs, enumErr := pool.M.GetAll(ctx, owner)
	if enumErr != nil {
		clog.FromContext(ctx).Warnf("enumerating installations for %s failed: %v", owner, enumErr)
	}
	// A fixed order, so concurrent exchanges for the key settle on the same
	// installation. installs is not sorted in place: it may be a cache entry.
	installs = slices.SortedFunc(slices.Values(installs), func(a, b ghinstall.Installation) int {
		return cmp.Or(cmp.Compare(a.AppID, b.AppID), cmp.Compare(a.ID, b.ID))
	})
	for _, in := range installs {
		if in.ID == refused {
			continue
		}
		token, err := mint(in.Transport, in.ID)
		if err != nil {
			transient := isTransientMint(err)
			closeMintBody(err)
			if transient {
				// A retry might mint here. Moving past it would send the
				// key to an App a retry might not choose.
				clog.FromContext(ctx).Warnf("stickystore: minting on installation %d failed, keeping key %s: %v", in.ID, key, err)
				return 0, "", false
			}
			clog.FromContext(ctx).Infof("installation %d could not mint a token either (refused: %d): %v", in.ID, refused, err)
			continue
		}
		clog.FromContext(ctx).Infof("stickystore: installation %d was refused a token, moving key %s to installation %d", refused, key, in.ID)
		s.putSticky(ctx, key, in.ID, scope, identity, subject)
		return in.ID, token, true
	}
	// Only a complete list in which no installation could mint is conclusive.
	if enumErr == nil {
		repointMisses.Add(key, struct{}{})
	}
	return 0, "", false
}

// stickyGetFailed reports a sticky store read error on a checks:write
// exchange. The exchange fails with Unavailable so the caller retries: any
// installation picked without the mapping may belong to a different App than
// the one that owns the caller's check runs, and persisting that pick would
// move the key to it for good.
func stickyGetFailed(ctx context.Context, key string, err error) error {
	stickyStoreErrorsTotal.WithLabelValues("get").Inc()
	clog.FromContext(ctx).Warnf("stickystore: Get failed for key %s: %v", key, err)
	return status.Error(codes.Unavailable, "sticky routing store unavailable, retry the exchange")
}

// eligibleApps resolves the policy's app pin to configured app IDs in the
// selected owner's pool. Configured membership includes apps whose lookup
// currently fails, so incomplete installation results cannot narrow the pin.
// Returns nil when the policy does not restrict apps.
func (s *sts) eligibleApps(pool *ghinstall.OrgPool, owner string, tp *TrustPolicy) (map[int64]bool, error) {
	switch {
	case tp.App != "":
		id, configured := s.apps.Names[tp.App]
		if !configured {
			var err error
			id, err = strconv.ParseInt(tp.App, 10, 64)
			configured = err == nil && s.apps.IDs[id]
		}
		if !configured {
			return nil, status.Errorf(codes.FailedPrecondition, "trust policy app %q is not a configured app", tp.App)
		}
		if !pool.AppIDs[id] {
			return nil, status.Errorf(codes.FailedPrecondition, "trust policy app %q is not configured for %q", tp.App, owner)
		}
		return map[int64]bool{id: true}, nil
	case tp.appPattern != nil:
		eligible := make(map[int64]bool)
		for name, id := range s.apps.Names {
			if pool.AppIDs[id] && tp.appPattern.MatchString(name) {
				eligible[id] = true
			}
		}
		if len(eligible) == 0 {
			return nil, status.Errorf(codes.FailedPrecondition, "trust policy app_pattern %q matches no configured apps for %q", tp.AppPattern, owner)
		}
		return eligible, nil
	}
	if s.requireAppPin {
		return nil, status.Error(codes.FailedPrecondition, "trust policy must pin an app (app or app_pattern)")
	}
	return nil, nil
}

// getPinnedInstall picks among owner's installations of the eligible apps.
// eligible must already be scoped to the selected pool by eligibleApps.
// checks:write policies pick deterministically by route key so check-run
// ownership stays stable with or without a sticky store (and stick within
// the eligible set when one is configured); other policies use capacity-aware
// selection. Absence conclusions (no candidates, cached sticky install
// missing) are confirmed with GetAllFresh — GetAll's negative cache can hide
// a newly installed app behind a nil error — and confirmed absences are
// cached to throttle the fresh walks.
func (s *sts) getPinnedInstall(ctx context.Context, pool *ghinstall.OrgPool, owner, scope, identity, subject string, checksWrite bool, eligible map[int64]bool) (*ghinstallation.AppsTransport, int64, error) {
	insts, enumErr := pool.M.GetAll(ctx, owner)
	candidates := eligibleInstalls(insts, eligible)
	fresh := false
	if len(candidates) == 0 {
		if enumErr != nil {
			return nil, 0, enumErr
		}
		missKey := pinMissKey(owner, eligible)
		if _, confirmed := pinMisses.Get(missKey); confirmed {
			return nil, 0, pinMissErr(owner, eligible, nil)
		}
		recordMiss := func(insts []ghinstall.Installation, err error) {
			if err == nil && len(eligibleInstalls(insts, eligible)) == 0 {
				pinMisses.Add(missKey, struct{}{})
			}
		}
		insts, enumErr = s.getAllFreshShared(ctx, pool, owner, recordMiss)
		candidates = eligibleInstalls(insts, eligible)
		fresh = true
		if len(candidates) == 0 {
			if enumErr != nil {
				return nil, 0, enumErr
			}
			return nil, 0, pinMissErr(owner, eligible, nil)
		}
	}

	key := routekey.Key(scope, identity, subject)
	sticky := s.sticky != nil && checksWrite
	if sticky {
		cachedID, ok, err := s.sticky.Get(ctx, key)
		if err != nil {
			return nil, 0, stickyGetFailed(ctx, key, err)
		}
		if ok {
			inst, present, eligibleOK := locate(insts, eligible, cachedID)
			if eligibleOK {
				return inst.Transport, inst.ID, nil
			}
			// Present but ineligible is proof; absence needs confirmation,
			// since an incomplete enumeration cannot prove the install is
			// gone.
			if !present {
				if enumErr != nil {
					return nil, 0, enumErr
				}
				absKey := stickyAbsenceKey(owner, cachedID)
				_, confirmed := pinMisses.Get(absKey)
				if !confirmed && !fresh {
					recordAbsent := func(freshInsts []ghinstall.Installation, err error) {
						if err != nil {
							return
						}
						if _, p, _ := locate(freshInsts, eligible, cachedID); !p {
							pinMisses.Add(absKey, struct{}{})
						}
					}
					freshInsts, freshErr := s.getAllFreshShared(ctx, pool, owner, recordAbsent)
					inst, present, eligibleOK = locate(freshInsts, eligible, cachedID)
					if eligibleOK {
						return inst.Transport, inst.ID, nil
					}
					if !present && freshErr != nil {
						return nil, 0, freshErr
					}
					// Use the fresh result, including an empty set, so an
					// older snapshot cannot override this confirmation.
					candidates, enumErr = eligibleInstalls(freshInsts, eligible), freshErr
					fresh = true
				}
				if !present && !confirmed {
					pinMisses.Add(absKey, struct{}{})
				}
			}
			clog.FromContext(ctx).Infof("sticky install %d not in pinned app set for %s", cachedID, owner)
		}
	}

	if checksWrite && (fresh || len(candidates) < len(eligible)) {
		var err error
		if candidates, err = s.confirmStableCandidates(ctx, pool, owner, eligible, candidates, fresh, enumErr); err != nil {
			return nil, 0, err
		}
		if len(candidates) == 0 {
			return nil, 0, pinMissErr(owner, eligible, nil)
		}
	}

	var pick ghinstall.Installation
	if checksWrite {
		// Configuration order must not change check-run ownership. candidates
		// is a private slice, so sorting cannot mutate a manager or cache entry.
		//
		// An uninstalled app's positive-cache entry has no TTL, so it stays in
		// candidates until process restart; a hash landing on it fails closed
		// at mint. Rotation and quota picks move off a dead install on their
		// own — this deterministic pick is the one that cannot.
		slices.SortFunc(candidates, func(a, b ghinstall.Installation) int {
			if order := cmp.Compare(a.AppID, b.AppID); order != 0 {
				return order
			}
			return cmp.Compare(a.ID, b.ID)
		})
		pick = candidates[routekey.Index(scope, identity, subject, len(candidates))]
	} else if qp, ok := ghinstall.PickByQuota(ctx, candidates, pool.Quota); ok {
		pick = qp
	} else {
		k := pinMissKey(owner, eligible)
		ctr, ok := pinFallbacks.Get(k)
		if !ok {
			ctr = new(atomic.Uint64)
			pinFallbacks.Add(k, ctr)
		}
		pick = candidates[ctr.Add(1)%uint64(len(candidates))]
	}
	if sticky {
		s.putSticky(ctx, key, pick.ID, scope, identity, subject)
	}
	return pick.Transport, pick.ID, nil
}

// pinCandidateSnapshot keeps the authoritative candidates separate from the
// installation identities observed before and during confirmation. Remembering
// both observations lets new installations trigger a refresh without repeatedly
// confirming an unchanged stale list that the fresh walk already corrected.
type pinCandidateSnapshot struct {
	candidates []ghinstall.Installation
	observed   map[int64]int64 // installation ID -> App ID
}

func newPinCandidateSnapshot(candidates, observed []ghinstall.Installation) pinCandidateSnapshot {
	snapshot := pinCandidateSnapshot{
		candidates: slices.Clone(candidates),
		observed:   make(map[int64]int64, len(candidates)+len(observed)),
	}
	for _, inst := range observed {
		snapshot.observed[inst.ID] = inst.AppID
	}
	for _, inst := range candidates {
		snapshot.observed[inst.ID] = inst.AppID
	}
	return snapshot
}

// confirmStableCandidates enforces set stability for checks:write picks:
// hashing a subset flips ownership when it heals, and replicas holding
// divergent partial views would persist different assignments. An enumeration
// error with missing eligible apps fails closed; error-free incompleteness
// can be a negative-cache omission, so it is confirmed fresh before hashing.
// Cached confirmations are reused until expiry or a new installation is
// observed. Retaining confirmed candidates also prevents a delayed caller's
// older enumeration from overriding a completed confirmation.
func (s *sts) confirmStableCandidates(ctx context.Context, pool *ghinstall.OrgPool, owner string, eligible map[int64]bool, candidates []ghinstall.Installation, fresh bool, enumErr error) ([]ghinstall.Installation, error) {
	if enumErr != nil && len(candidates) < len(eligible) {
		return nil, enumErr
	}
	s.pinCandidatesOnce.Do(func() {
		s.pinCandidates = expirablelru.NewLRU[string, pinCandidateSnapshot](pinCacheSize, nil, pinConfirmTTL)
	})
	incKey := pinMissKey(owner, eligible)
	if fresh {
		s.pinCandidates.Add(incKey, newPinCandidateSnapshot(candidates, nil))
		return candidates, nil
	}
	if cached, ok := s.pinCandidates.Get(incKey); ok {
		known := true
		for _, inst := range candidates {
			if appID, ok := cached.observed[inst.ID]; !ok || appID != inst.AppID {
				known = false
				break
			}
		}
		if known {
			return slices.Clone(cached.candidates), nil
		}
	}
	observed := candidates
	recordCandidates := func(insts []ghinstall.Installation, err error) {
		freshEligible := eligibleInstalls(insts, eligible)
		if err == nil || len(freshEligible) == len(eligible) {
			s.pinCandidates.Add(incKey, newPinCandidateSnapshot(freshEligible, observed))
		}
	}
	freshInsts, freshErr := s.getAllFreshShared(ctx, pool, owner, recordCandidates)
	candidates = eligibleInstalls(freshInsts, eligible)
	if freshErr != nil && len(candidates) < len(eligible) {
		return nil, freshErr
	}
	return candidates, nil
}

// getAllFreshShared collapses concurrent GetAllFresh confirmation walks for
// the same owner into one. The leader detaches from its caller's cancellation
// so waiters sharing the walk are not failed by an unrelated cancel, and its
// own pinConfirmTimeout expiring surfaces as Unavailable rather than
// DeadlineExceeded because no caller's deadline fired; the result pairs
// installations with the enumeration error, preserving partial-enumeration
// semantics. A shared walk may have started before a
// waiter's own cache observation, so a confirmation can lag reality by up to
// the walk's duration. record, when non-nil, receives the flight's result on
// every path — normal completion and caller cancellation — so recording
// logic lives in one place and a completed walk is never discarded.
func (s *sts) getAllFreshShared(ctx context.Context, pool *ghinstall.OrgPool, owner string, record func([]ghinstall.Installation, error)) ([]ghinstall.Installation, error) {
	ch := s.pinFreshFlight.DoChan(owner, func() (any, error) {
		workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pinConfirmTimeout)
		defer cancel()
		insts, err := pool.M.GetAllFresh(workCtx, owner)
		if status.Code(err) == codes.DeadlineExceeded {
			err = status.Errorf(codes.Unavailable, "confirming installations for %q: %v", owner, err)
		}
		return insts, err
	})
	select {
	case <-ctx.Done():
		if record != nil {
			go func() {
				res := <-ch
				insts, _ := res.Val.([]ghinstall.Installation)
				record(insts, res.Err)
			}()
		}
		return nil, status.FromContextError(ctx.Err()).Err()
	case res := <-ch:
		insts, _ := res.Val.([]ghinstall.Installation)
		if record != nil {
			record(insts, res.Err)
		}
		return insts, res.Err
	}
}

// eligibleInstalls filters insts to installations of the eligible apps.
func eligibleInstalls(insts []ghinstall.Installation, eligible map[int64]bool) []ghinstall.Installation {
	out := make([]ghinstall.Installation, 0, len(insts))
	for _, inst := range insts {
		if eligible[inst.AppID] {
			out = append(out, inst)
		}
	}
	return out
}

// pinMissErr names the eligible apps that have no installation for owner.
func pinMissErr(owner string, eligible map[int64]bool, candidates []ghinstall.Installation) error {
	present := make(map[int64]bool, len(candidates))
	for _, c := range candidates {
		present[c.AppID] = true
	}
	missing := make([]int64, 0, len(eligible))
	for id := range eligible {
		if !present[id] {
			missing = append(missing, id)
		}
	}
	slices.Sort(missing)
	return status.Errorf(codes.FailedPrecondition, "no installation for %q matches the trust policy app pin (missing apps %v)", owner, missing)
}

// stickyAbsenceKey identifies a confirmed-absent installation for owner.
func stickyAbsenceKey(owner string, installID int64) string {
	return fmt.Sprintf("%s|inst|%d", owner, installID)
}

// pinMissKey identifies a confirmed (owner, eligible apps) pin miss.
func pinMissKey(owner string, eligible map[int64]bool) string {
	return fmt.Sprintf("%s|%v", owner, slices.Sorted(maps.Keys(eligible)))
}

// locate finds the installation with the given ID in insts, reporting
// whether it is present and whether its app is eligible.
func locate(insts []ghinstall.Installation, eligible map[int64]bool, id int64) (inst ghinstall.Installation, present, ok bool) {
	for _, c := range insts {
		if c.ID == id {
			return c, true, eligible[c.AppID]
		}
	}
	return ghinstall.Installation{}, false, false
}

// lookupInstallAndTrustPolicy resolves the installation, enforces the
// organization trusted-issuer allowlist, loads the trust policy, and calls
// authorize on it before picking the exchange installation.
//
// The caller is unauthorized until authorize passes, so the app pin is only
// resolved (and its errors surfaced) after it. If authorize fails, the policy
// and the installation that read it are still returned for the audit event.
//
// issuer must be the value apiauth.ExtractIssuer returned — the same one
// provider.Get was given — because allowlist entries are always written with a
// scheme, and ExtractIssuer applies auth.NormalizeIssuer. In practice the two
// forms coincide for every token that reaches here: the only value
// NormalizeIssuer rewrites is the schemeless "accounts.google.com", and
// TrustPolicy.CheckToken rejects that outright because
// oidcvalidate.IsValidIssuer returns false for it. Passing the normalized value
// is the conservative choice should either of those change.
func (s *sts) lookupInstallAndTrustPolicy(ctx context.Context, scope, identity, subject, issuer string, authorize func(*OrgTrustPolicy) error) (*ghinstallation.AppsTransport, int64, *OrgTrustPolicy, *IssuerDecision, error) {
	otp := &OrgTrustPolicy{}
	var tp trustPolicy = &otp.TrustPolicy

	// Keep accepting the leading ./ form supported by the path parser.
	if strings.Count(strings.TrimPrefix(scope, "./"), "/") > 1 {
		return nil, 0, nil, nil, status.Error(codes.InvalidArgument, "scope must be an organization or organization/repository")
	}

	owner, repo := path.Dir(scope), path.Base(scope)
	scopedToRepo := owner != "."
	if !scopedToRepo {
		owner, repo = repo, s.policyRepo()
	}
	// Look up the org's app pool.
	pool, err := s.router.GetPool(owner)
	orgPolicyOnly := s.orgPolicyOnly
	if err == nil && pool.OrgPolicyOnly != nil && *pool.OrgPolicyOnly {
		orgPolicyOnly = true
	}
	if orgPolicyOnly && repo != s.policyRepo() {
		return nil, 0, nil, nil, status.Error(codes.PermissionDenied, "repository trust policies are disabled")
	}

	// If the repo is the org policy repo, then parse with an org policy even
	// if the repo was specified explicitly because we will reject the
	// repositories field in policies otherwise.
	if repo == s.policyRepo() {
		tp = otp
	}

	if err != nil {
		return nil, 0, nil, nil, err
	}

	tpKey := cacheTrustPolicyKey{owner: owner, repo: repo, identity: identity}

	// A source that remembers missing policies answers them before routing
	// spends an installation lookup on them.
	if mc, ok := s.policySource().(missingPolicyCache); ok && mc.knownMissing(ctx, tpKey) {
		return nil, 0, nil, nil, TrustPolicyNotFound(tpKey.identity)
	}

	// Read the trust policy using any available installation in this org's pool.
	readAtr, readID, err := pool.M.Get(ctx, owner, scope, identity)
	if err != nil {
		return nil, 0, nil, nil, err
	}

	// Enforce the organization trusted-issuer allowlist before spending a policy
	// read or a second token mint on an issuer we may reject.
	//
	// This runs AFTER pool.M.Get even though it ignores its return values: Get's
	// negative install cache rejects an owner the App is not installed on before
	// we do any allowlist work, which bounds the API amplification an arbitrary
	// caller-supplied scope can drive.
	decision, err := s.checkOrgTrustedIssuers(ctx, owner, issuer)
	if err != nil {
		return nil, 0, nil, decision, err
	}

	// A source that reads through the installations mints with the one that
	// answered, as it is known to work for this org right now. Any other
	// source sees only owner, repo and identity, and the exchange mints with
	// the installation picked above.
	var raw []byte
	if src, ok := s.policySource().(installationSource); ok {
		raw, readAtr, readID, err = src.trustPolicyVia(ctx, tpKey, scope, pool, readAtr, readID)
	} else {
		var res TrustPolicyResult
		res, err = s.policySource().TrustPolicy(ctx, TrustPolicyRequest{Owner: owner, Repo: repo, Identity: identity})
		raw = res.Raw
	}
	if err != nil {
		return nil, 0, nil, decision, err
	}
	if err := parseTrustPolicy(ctx, raw, identity, tp); err != nil {
		return nil, 0, nil, decision, err
	}

	// A repo-scoped request limits the token to that repo, unless an org
	// policy read for it names its own repositories. Applied after parsing so
	// a policy's repository_ids replace this default instead of colliding
	// with it in Compile.
	if scopedToRepo && !otp.CallerRepository && len(otp.Repositories) == 0 && len(otp.RepositoryIDs) == 0 {
		otp.Repositories = []string{repo}
	}

	if err := authorize(otp); err != nil {
		return nil, readID, otp, decision, err
	}

	// Now that the caller is authorized, pick the exchange installation.
	atr, id, err := s.getExchangeInstall(ctx, pool, owner, scope, identity, subject, &otp.TrustPolicy, readAtr, readID)
	if err != nil {
		return nil, 0, nil, decision, err
	}

	return atr, id, otp, decision, nil
}

// lookupTrustPolicyWithRetry fetches the raw trust policy, retrying with
// different installations from the pool if the first attempt is rate-limited
// or the installation cannot see the policy repository. It returns the
// installation that answered, which the exchange mints with by default.
func (s *sts) lookupTrustPolicyWithRetry(ctx context.Context, pool *ghinstall.OrgPool, atr *ghinstallation.AppsTransport, id int64, owner, scope, identity string, tpKey cacheTrustPolicyKey) (*ghinstallation.AppsTransport, int64, string, error) {
	known := unreadablePolicyRepos.Get(policyRepoKey{owner: tpKey.owner, repo: tpKey.repo})
	if known.all {
		clog.InfoContextf(ctx, "no installation could read %s/%s recently", tpKey.owner, tpKey.repo)
		return atr, id, "", &policyRepoUnreadableError{identity: tpKey.identity}
	}

	tried := maps.Clone(known.installs)
	if tried == nil {
		tried = map[int64]bool{}
	}
	// An installation known not to see the repository is not asked again,
	// unless the policy is cached and the read costs no mint.
	var raw string
	var err error = &policyRepoUnreadableError{identity: tpKey.identity}
	read := false
	if _, cached := trustPolicies.Get(tpKey); cached || !tried[id] {
		raw, err = s.readTrustPolicy(ctx, atr, id, tpKey)
		read = true
	}
	tried[id] = true
	if pool.AppCount <= 1 {
		return atr, id, raw, err
	}

	if isRateLimit(err) {
		// A quota-based pick can hand back an App already tried: a secondary
		// limit leaves its remaining quota high. Reading it again would only
		// spend another mint on a limited App, so the next untried
		// installation is read instead. GetAll serves from the installation
		// cache, and is called at most once per request.
		var installs []ghinstall.Installation
		enumerated := false
		nextUntried := func() (*ghinstallation.AppsTransport, int64, bool) {
			if !enumerated {
				enumerated = true
				var enumErr error
				if installs, enumErr = pool.M.GetAll(ctx, owner); enumErr != nil {
					clog.WarnContextf(ctx, "enumerating installations for %s failed: %v", owner, enumErr)
				}
			}
			for _, in := range installs {
				if !tried[in.ID] {
					return in.Transport, in.ID, true
				}
			}
			return nil, 0, false
		}

		retries := min(maxRetry, pool.AppCount-1)
		for i := range retries {
			clog.InfoContextf(ctx, "policy read rate-limited, trying next app (%d/%d)", i+1, retries)
			rAtr, rId, rErr := pool.M.Get(ctx, owner, scope, identity)
			if rErr != nil {
				continue
			}
			if tried[rId] {
				var ok bool
				if rAtr, rId, ok = nextUntried(); !ok {
					break
				}
			}
			tried[rId] = true
			raw, err = s.readTrustPolicy(ctx, rAtr, rId, tpKey)
			if !isRateLimit(err) {
				atr, id, read = rAtr, rId, true
				break
			}
		}
	}

	if isPolicyRepoUnreadable(err) {
		// Only a refusal just received is recorded: re-adding a skipped
		// installation would push the entry's expiry out on every request.
		if read {
			unreadablePolicyRepos.Record(policyRepoKey{owner: tpKey.owner, repo: tpKey.repo}, id)
		}
		return s.lookupTrustPolicyOnUntried(ctx, pool, owner, tpKey, tried, atr, id, err)
	}
	return atr, id, raw, err
}

// lookupTrustPolicyOnUntried reads the trust policy with each installation of
// the pool not yet in tried, until one can see the policy repository. An App
// installed on selected repositories only cannot, while another App of the
// same pool usually can.
//
// It enumerates with GetAll rather than rotating through pool.M.Get:
// pickByQuota is argmax(remaining) with no rotation, and an installation that
// cannot read the repository keeps the most headroom exactly because every
// read on it fails, so Get would keep returning it.
//
// GitHub answers a repository that does not exist with the same 422, so any
// caller can make this walk run by naming one. It is capped at maxRetry reads,
// as rate-limit rotation is. Each installation's 422 is remembered in
// unreadablePolicyRepos, so the next request for the repository goes on with
// the installations not yet asked, and once every installation has answered,
// the repository is answered without a mint.
func (s *sts) lookupTrustPolicyOnUntried(ctx context.Context, pool *ghinstall.OrgPool, owner string, tpKey cacheTrustPolicyKey, tried map[int64]bool, atr *ghinstallation.AppsTransport, id int64, err error) (*ghinstallation.AppsTransport, int64, string, error) {
	repoKey := policyRepoKey{owner: tpKey.owner, repo: tpKey.repo}

	// A partial list is still worth trying; err stays the answer if it runs out.
	installs, enumErr := pool.M.GetAll(ctx, owner)
	if enumErr != nil {
		clog.WarnContextf(ctx, "enumerating installations for %s failed: %v", owner, enumErr)
	}
	reads := 0
	for _, in := range installs {
		if tried[in.ID] {
			continue
		}
		if reads == maxRetry {
			break
		}
		reads++
		tried[in.ID] = true
		clog.InfoContextf(ctx, "installation %d cannot read %s/%s, trying installation %d", id, tpKey.owner, tpKey.repo, in.ID)
		raw, rerr := s.readTrustPolicy(ctx, in.Transport, in.ID, tpKey)
		if !isPolicyRepoUnreadable(rerr) {
			return in.Transport, in.ID, raw, rerr
		}
		unreadablePolicyRepos.Record(repoKey, in.ID)
	}

	clog.WarnContextf(ctx, "no installation could read %s/%s for trust policy %q", tpKey.owner, tpKey.repo, tpKey.identity)
	// Agreement needs a complete list in which every installation answered,
	// over this and earlier requests, not one that ran out of reads.
	if enumErr == nil && len(installs) > 0 {
		known := unreadablePolicyRepos.Get(repoKey)
		agreed := true
		for _, in := range installs {
			agreed = agreed && known.installs[in.ID]
		}
		if agreed {
			unreadablePolicyRepos.Settle(repoKey)
		}
	}
	return atr, id, "", err
}

// policyRepoKey identifies a policy repository regardless of identity, so a
// caller cannot step around unreadablePolicyRepos by varying the identity.
type policyRepoKey struct {
	owner string
	repo  string
}

// unreadableRepo is what the pool knows about a policy repository it could
// not read: the installations GitHub refused a token for, and whether that is
// every installation of the pool.
type unreadableRepo struct {
	installs map[int64]bool
	all      bool
}

// unreadableRepos remembers, per policy repository, which installations could
// not see it. Entries live a minute past the last refusal, so a repository that
// is created, or added to an installation's selection, is picked up quickly.
// The LRU is behind a mutex because an entry is read, extended and written
// back; the LRU's own lock covers only one of those.
type unreadableRepos struct {
	mu  sync.Mutex
	lru *expirablelru.LRU[policyRepoKey, unreadableRepo]
}

var unreadablePolicyRepos = &unreadableRepos{
	lru: expirablelru.NewLRU[policyRepoKey, unreadableRepo](200, nil, time.Minute),
}

// Get returns a copy of what is known about key; the zero value when nothing is.
func (r *unreadableRepos) Get(key policyRepoKey) unreadableRepo {
	r.mu.Lock()
	defer r.mu.Unlock()
	known, _ := r.lru.Get(key)
	return unreadableRepo{installs: maps.Clone(known.installs), all: known.all}
}

// Record remembers that installation install could not see key's repository.
func (r *unreadableRepos) Record(key policyRepoKey, install int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	known, _ := r.lru.Get(key)
	installs := maps.Clone(known.installs)
	if installs == nil {
		installs = map[int64]bool{}
	}
	installs[install] = true
	r.lru.Add(key, unreadableRepo{installs: installs, all: known.all})
}

// Settle marks key's repository as unreadable by every installation.
func (r *unreadableRepos) Settle(key policyRepoKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	known, _ := r.lru.Get(key)
	r.lru.Add(key, unreadableRepo{installs: known.installs, all: true})
}

// Remove forgets key's repository.
func (r *unreadableRepos) Remove(key policyRepoKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lru.Remove(key)
}

// policyRepoUnreadableError reports that GitHub refused to mint the
// contents:read token for the policy repository with a 422 that is not a rate
// limit: the installation cannot see that repository, or it does not exist. It
// describes the installation, not the policy, so it seeds no policy cache, and
// the pool may still read the policy through another App.
//
// Callers get the same NotFound as for a missing policy: anything else would
// tell them whether a private repository exists. The cause goes to the log.
type policyRepoUnreadableError struct {
	identity string
}

func (e *policyRepoUnreadableError) Error() string {
	return e.GRPCStatus().Message()
}

func (e *policyRepoUnreadableError) GRPCStatus() *status.Status {
	return status.Newf(codes.NotFound, "unable to find trust policy for %q", e.identity)
}

func isPolicyRepoUnreadable(err error) bool {
	var e *policyRepoUnreadableError
	return errors.As(err, &e)
}

// isUnreadableRepoMint reports a policy-read mint that GitHub refused because
// the installation cannot see the repository. GitHub also answers an over-used
// token endpoint with 422; the rate-limit headers tell the two apart.
func isUnreadableRepoMint(err error) bool {
	var mintErr *ghinstallation.HTTPError
	return errors.As(err, &mintErr) && mintErr.Response != nil &&
		mintErr.Response.StatusCode == http.StatusUnprocessableEntity &&
		!isMintRateLimit(mintErr.Response)
}

// isRateLimit reports whether err is a gRPC ResourceExhausted error,
// indicating a GitHub API rate limit (403 secondary or 429 primary).
func isRateLimit(err error) bool {
	if err == nil {
		return false
	}
	st, ok := status.FromError(err)
	return ok && st.Code() == codes.ResourceExhausted
}

// isProvenRateLimit reports whether err is PROVEN to be a rate limit, not
// merely a 403. go-github types a *RateLimitError for a 403/429
// carrying X-RateLimit-Remaining: 0, and *AbuseRateLimitError for a secondary
// limit, but only when the response documentation_url ends with a known
// rate-limit anchor (github.go CheckResponse). GitHub also answers a secondary
// limit with a bare 403 that carries Retry-After but no matching anchor, which
// go-github leaves as a plain *ErrorResponse; the header fallback below catches
// that so it is not mistaken for a permission denial. This mirrors isMintRateLimit.
//
// A 403 with none of these markers is NOT counted: it is a permission failure
// (resource not accessible by integration, IP allowlist, SAML/SSO, ToS lock),
// and mislabeling it as a rate limit both misleads operators and burns quota
// rotating apps that cannot help.
func isProvenRateLimit(err error) bool {
	if err == nil {
		return false
	}
	var rateLimitErr *github.RateLimitError
	var abuseRateLimitErr *github.AbuseRateLimitError
	if errors.As(err, &rateLimitErr) || errors.As(err, &abuseRateLimitErr) {
		return true
	}
	var errResp *github.ErrorResponse
	if !errors.As(err, &errResp) || errResp.Response == nil {
		return false
	}
	if errResp.Response.StatusCode == http.StatusTooManyRequests {
		return true
	}
	// A 403 carrying Retry-After (secondary limit) or an exhausted remaining
	// count (primary limit) is a rate limit even when go-github's anchor match
	// failed to type it.
	return errResp.Response.StatusCode == http.StatusForbidden &&
		(errResp.Response.Header.Get("Retry-After") != "" ||
			errResp.Response.Header.Get("X-RateLimit-Remaining") == "0")
}

// isForbidden reports whether err is a GitHub 403. It must be called only after
// isProvenRateLimit has returned false: a rate-limited 403 (Retry-After or an
// exhausted remaining count) also has status 403, so on its own isForbidden does
// not distinguish a permission denial from a rate limit. In fetchTrustPolicyRaw
// the isProvenRateLimit gate runs first, so anything reaching here is a genuine
// permission-denied response.
func isForbidden(err error) bool {
	var errResp *github.ErrorResponse
	return errors.As(err, &errResp) && errResp.Response != nil &&
		errResp.Response.StatusCode == http.StatusForbidden
}

// isRateLimitedMint recognizes a rate limit from the token endpoint: a 429, a
// Retry-After or exhausted-quota header on any status, or a secondary-limit
// body on a 403. These surface as *ghinstallation.HTTPError, which
// isProvenRateLimit cannot see. classifyMintError reads a bounded body and
// closes it; isForbiddenMint, which runs after this, needs no body for the
// verdicts left once a secondary-limit body has been ruled out here.
func isRateLimitedMint(ctx context.Context, owner string, err error) bool {
	var mintErr *ghinstallation.HTTPError
	return errors.As(err, &mintErr) && mintErr.Response != nil &&
		classifyMintError(ctx, owner, err).kind == fetchRateLimited
}

// isForbiddenMint recognizes permission denials from the token endpoint, where
// go-github never sees the response. Reuse the issuer lookup's classification so
// header- and body-marked rate limits remain distinct from permission failures.
// classifyMintError reads a bounded body and closes it.
func isForbiddenMint(ctx context.Context, owner string, err error) bool {
	var mintErr *ghinstallation.HTTPError
	return errors.As(err, &mintErr) && mintErr.Response != nil &&
		mintErr.Response.StatusCode == http.StatusForbidden &&
		classifyMintError(ctx, owner, err).kind == fetchForbidden
}

type trustPolicy interface {
	Compile() error
}

// readTrustPolicy returns the raw trust policy read with one installation,
// labelling the request context with it for the rate-limit metrics. The raw
// YAML is served from the LRU cache when available; on a miss it is read from
// GitHub via a short-lived contents:read token that is revoked after the read.
func (s *sts) readTrustPolicy(ctx context.Context, base *ghinstallation.AppsTransport, install int64, tpKey cacheTrustPolicyKey) (string, error) {
	ctx = ghtransport.EnrichContext(ctx, base.AppID(), install)
	return s.fetchTrustPolicyRaw(ctx, base, install, tpKey)
}

// parseTrustPolicy parses and compiles raw into tp. Whatever the source, a
// policy that does not parse or compile is reported exactly like a missing
// one, so a caller cannot probe which policies exist.
func parseTrustPolicy(ctx context.Context, raw []byte, identity string, tp trustPolicy) error {
	if err := yaml.UnmarshalStrict(raw, tp); err != nil {
		clog.InfoContextf(ctx, "failed to parse trust policy: %v", err)
		return TrustPolicyNotFound(identity)
	}
	if err := tp.Compile(); err != nil {
		clog.InfoContextf(ctx, "failed to compile trust policy: %v", err)
		return TrustPolicyNotFound(identity)
	}
	return nil
}

// fetchTrustPolicyRaw returns the raw YAML for a trust policy, serving
// from the LRU cache when possible and falling back to the GitHub API.
func (s *sts) fetchTrustPolicyRaw(ctx context.Context, base *ghinstallation.AppsTransport, install int64, tpKey cacheTrustPolicyKey) (string, error) {
	if raw, found, err := cachedTrustPolicyRaw(ctx, tpKey); found {
		return raw, err
	}
	return s.fetchTrustPolicyRawAfterCacheMiss(ctx, base, install, tpKey)
}

// cachedTrustPolicyRaw checks the three caches that can terminate a policy
// read: a cached policy, a cached 404, and the 403 cooldown. The same check
// runs inside the flight: a caller can miss here and be descheduled until
// after an earlier flight has filled a cache entry.
func cachedTrustPolicyRaw(ctx context.Context, tpKey cacheTrustPolicyKey) (string, bool, error) {
	if cached, ok := trustPolicies.Get(tpKey); ok {
		if cached == negativeCacheConst {
			clog.InfoContextf(ctx, "negative cache hit for %s", tpKey)
			return "", true, status.Errorf(codes.NotFound, "unable to find trust policy for %q", tpKey.identity)
		}
		clog.InfoContextf(ctx, "found trust policy in cache for %s", tpKey)
		return cached, true, nil
	}

	// A recent permission 403 short-circuits the mint/read/revoke cycle for the
	// cooldown window, so a misconfigured org stops re-probing GitHub on every
	// exchange. Distinct from the 404 negative cache: this returns
	// PermissionDenied and expires faster (see forbiddenPolicyTTL).
	if _, ok := forbiddenPolicies.Get(tpKey); ok {
		clog.InfoContextf(ctx, "forbidden cooldown hit for %s", tpKey)
		return "", true, forbiddenStatus(tpKey.owner)
	}
	return "", false, nil
}

// policyReadResult is a flight's outcome together with the installation that
// produced it, so a waiter can tell an inherited rate limit from its own.
type policyReadResult struct {
	raw     string
	install int64
}

// fetchTrustPolicyRawAfterCacheMiss joins the flight for tpKey. Only the
// leader reads GitHub and writes to the shared caches; each waiter can still
// leave when its own request context is canceled. The flight is keyed exactly
// like the caches, so no two concurrent readers can write the same entry.
//
// A rate limit, like a policy repository the installation cannot see, belongs
// to the installation that hit it. A waiter that picked a different
// installation does not report it as its own, because
// lookupTrustPolicyWithRetry would count it against the waiter's rotation
// budget and could exhaust it without ever reading the waiter's healthy
// installation. The waiter re-reads on its own installation instead, a
// bounded number of times so a stream of flights led from a limited
// installation cannot hold it indefinitely.
func (s *sts) fetchTrustPolicyRawAfterCacheMiss(ctx context.Context, base *ghinstallation.AppsTransport, install int64, tpKey cacheTrustPolicyKey) (string, error) {
	key := fmt.Sprintf("%q/%q/%q", tpKey.owner, tpKey.repo, tpKey.identity)
	for rejoins := 0; ; rejoins++ {
		ch := policyReadFlight.DoChan(key, func() (any, error) {
			raw, err := s.leadPolicyRead(ctx, base, install, tpKey)
			return policyReadResult{raw: raw, install: install}, err
		})
		select {
		case <-ctx.Done():
			return "", status.FromContextError(ctx.Err()).Err()
		case res := <-ch:
			if res.Err == nil {
				return res.Val.(policyReadResult).raw, nil
			}
			leader, ok := res.Val.(policyReadResult)
			if ok && (isRateLimit(res.Err) || isPolicyRepoUnreadable(res.Err)) && leader.install != install && rejoins < maxInheritedRateLimitRejoins {
				clog.InfoContextf(ctx, "policy read for %q inherited %v from installation %d, re-reading with installation %d", tpKey.identity, status.Code(res.Err), leader.install, install)
				continue
			}
			return "", res.Err
		}
	}
}

// leadPolicyRead is the body of a policy-read flight: it re-checks the
// caches, then reads GitHub on the flight's own deadline.
func (s *sts) leadPolicyRead(ctx context.Context, base *ghinstallation.AppsTransport, install int64, tpKey cacheTrustPolicyKey) (string, error) {
	if raw, found, err := cachedTrustPolicyRaw(ctx, tpKey); found {
		return raw, err
	}
	// WithoutCancel keeps the leader's request values (logger, app and
	// installation) but detaches its cancellation, so the only deadline
	// the read can see is policyReadTimeout.
	workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), policyReadTimeout)
	defer cancel()
	raw, err := s.fetchTrustPolicyRawUncached(workCtx, base, install, tpKey)
	if status.Code(err) == codes.DeadlineExceeded {
		// The shared read hit policyReadTimeout. No waiter gave up, so
		// report a transient GitHub failure the caller may retry, not a
		// deadline the caller never set. Nothing is cached.
		clog.WarnContextf(ctx, "trust policy read for %q timed out after %v", tpKey.identity, policyReadTimeout)
		return "", status.Errorf(codes.Unavailable, "trust policy read for %q timed out", tpKey.identity)
	}
	return raw, err
}

// fetchTrustPolicyRawUncached mints a contents:read token, reads the policy
// from GitHub, and fills the caches. It runs only as a flight leader on the
// flight's own context, so a context error here is policyReadTimeout, never a
// waiter giving up.
func (s *sts) fetchTrustPolicyRawUncached(ctx context.Context, base *ghinstallation.AppsTransport, install int64, tpKey cacheTrustPolicyKey) (string, error) {
	atr := ghtransport.ForInstallation(base, install)
	atr.InstallationTokenOptions = &github.InstallationTokenOptions{
		Repositories: []string{tpKey.repo},
		Permissions: &github.InstallationPermissions{
			Contents: new("read"),
		},
	}
	var mintedToken string
	defer func() {
		// No token was minted if client creation or token acquisition failed.
		// In particular, do not mint a new token solely to revoke it.
		if mintedToken == "" {
			return
		}
		revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), policyReadRevokeTimeout)
		defer cancel()
		if err := Revoke(revokeCtx, mintedToken, s.baseURL); err != nil {
			clog.WarnContextf(ctx, "failed to revoke token: %v", err)
		}
	}()

	client, err := newGitHubClient(atr, s.baseURL)
	if err != nil {
		return "", status.Errorf(codes.Internal, "creating GitHub client: %v", err)
	}
	// GetContents can fail transiently (a 5xx, a network blip, or a token-mint
	// error). Those must not be reported as NotFound, which masks the real cause
	// and offers no retry. Retry the transient class same-app with a short
	// backoff, sitting below the fleet rotation in lookupTrustPolicyWithRetry,
	// and surface an unresolved transient failure as Unavailable. Three classes
	// stop immediately instead: a proven rate limit (the rotation layer handles
	// it), a permission-denied 403 (no app can resolve it), and a 404 (the
	// genuine "no policy" answer that seeds the negative cache). A 404 is first
	// re-read twice, as GitHub can briefly 404 on a newly minted token (see
	// notFoundRereadDelays).
	read := func() (*github.RepositoryContent, error) {
		// GetContents would mint through this same transport. Acquire explicitly
		// so revocation knows which token to use even if the read times out.
		// The transport caches the token, so retries reuse it rather than
		// minting another.
		tok, err := atr.Token(ctx)
		if err != nil {
			return nil, err
		}
		mintedToken = tok
		file, _, _, err := client.Repositories.GetContents(ctx,
			tpKey.owner, tpKey.repo,
			path.Join(s.policyDirectory(), tpKey.identity+".sts.yaml"),
			&github.RepositoryContentGetOptions{},
		)
		return file, err
	}
	// sawNotFound records that GitHub answered 404 earlier in this fetch. It
	// limits the re-reads to one round per fetch (if a re-read fails
	// transiently and the backoff below retries op, a 404 then is not given
	// another ~4s), and it stops a later rate limit in the same fetch from
	// treating the policy as merely unreachable (see the rate-limit branch).
	sawNotFound := false
	op := func() (string, error) {
		file, err := read()
		if isContentsNotFound(err) && !sawNotFound {
			sawNotFound = true
			file, err = rereadNotFound(ctx, tpKey, read)
		}
		if err == nil {
			if file == nil {
				// GetContents returns a nil file when the path is a directory;
				// GetContent would panic on it. Treat it as no policy.
				clog.InfoContextf(ctx, "trust policy path is not a file for %s", tpKey)
				staleTrustPolicies.Remove(tpKey)
				return "", backoff.Permanent(status.Errorf(codes.NotFound, "unable to find trust policy for %q", tpKey.identity))
			}
			raw, rerr := file.GetContent()
			if rerr != nil {
				clog.ErrorContextf(ctx, "failed to read trust policy: %v", rerr)
				staleTrustPolicies.Remove(tpKey)
				return "", backoff.Permanent(status.Errorf(codes.NotFound, "unable to find trust policy for %q", tpKey.identity))
			}
			// Populate the caches on the fresh-fetch path only. The stale-serve
			// branch below must not reach here, or it would renew the stale
			// entry's TTL on every rate-limited exchange and keep a stale policy
			// servable indefinitely.
			if evicted := trustPolicies.Add(tpKey, raw); evicted {
				clog.InfoContextf(ctx, "evicted cachekey %s", tpKey)
			}
			staleTrustPolicies.Add(tpKey, raw)
			return raw, nil
		}
		clog.InfoContextf(ctx, "failed to find trust policy: %v", err)

		// The read's own deadline passed; propagate rather than retry or mask.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", backoff.Permanent(status.FromContextError(err).Err())
		}
		// Rate limits FIRST, and only PROVEN ones: a typed rate-limit error or a
		// 429. A bare 403 is handled below as permission-denied, not here, so it
		// no longer masquerades as a rate limit (see isProvenRateLimit). A mint
		// that GitHub rate-limited never reaches go-github's types, so it is
		// checked separately (#1890).
		if isProvenRateLimit(err) || isRateLimitedMint(ctx, tpKey.owner, err) {
			if sawNotFound {
				// GitHub answered 404 earlier in this fetch and the re-reads
				// couldn't show otherwise, so treat that 404 as final, as a 404
				// that persists would be. Serving a stale copy here would serve
				// a policy GitHub just reported gone, and ResourceExhausted
				// would rotate apps to repeat the 404 and its re-reads.
				// rereadNotFound already dropped the stale copy.
				clog.InfoContextf(ctx, "rate-limited after a 404 for %s; treating the 404 as final", tpKey)
				trustPolicies.Add(tpKey, negativeCacheConst)
				return "", backoff.Permanent(status.Errorf(codes.NotFound, "unable to find trust policy for %q", tpKey.identity))
			}
			if stale, ok := staleTrustPolicies.Get(tpKey); ok {
				clog.InfoContextf(ctx, "rate-limited, serving stale cached trust policy for %s", tpKey)
				// Seed the primary cache so further exchanges during the
				// rate-limit window hit it instead of re-probing GitHub.
				trustPolicies.Add(tpKey, stale)
				return stale, nil
			}
			return "", backoff.Permanent(status.Errorf(codes.ResourceExhausted, "GitHub API rate limit exceeded for %q", tpKey.identity))
		}
		// A bare 403 is permission-denied, not a rate limit. Fail closed: do not
		// rotate apps in lookupTrustPolicyWithRetry, which keys off
		// ResourceExhausted, and drop any stale copy. Access may have been
		// revoked, so leaving the stale entry would let a later proven rate limit
		// on this key serve it (and re-seed the primary cache) after GitHub has
		// already refused the read. A permission problem is not one another app
		// can resolve. Seed the cooldown so the next exchange short-circuits
		// instead of re-minting a token to re-probe the same 403.
		if isForbidden(err) || isForbiddenMint(ctx, tpKey.owner, err) {
			clog.WarnContextf(ctx, "trust policy read forbidden for %q (403, not a rate limit): %v", tpKey.identity, err)
			staleTrustPolicies.Remove(tpKey)
			forbiddenPolicies.Add(tpKey, struct{}{})
			return "", backoff.Permanent(forbiddenStatus(tpKey.owner))
		}
		if isUnreadableRepoMint(err) {
			clog.WarnContextf(ctx, "installation %d cannot read %s/%s (422): %v", install, tpKey.owner, tpKey.repo, err)
			return "", backoff.Permanent(&policyRepoUnreadableError{identity: tpKey.identity})
		}
		if isContentsNotFound(err) {
			// The policy is definitively gone: drop the stale copy so a later
			// proven rate limit cannot serve a deleted policy. A 404 reaches
			// here once rereadNotFound found nothing, or on a later attempt in
			// the same fetch, after the one round of re-reads was used up.
			staleTrustPolicies.Remove(tpKey)
			trustPolicies.Add(tpKey, negativeCacheConst)
			return "", backoff.Permanent(status.Errorf(codes.NotFound, "unable to find trust policy for %q", tpKey.identity))
		}
		// A terminal token-mint 404 means the installation's access is
		// gone or revoked. Drop the stale copy for the same reason as the 403
		// branch above; the error stays NotFound as before. A rate-limited
		// mint never gets here: the rate-limit branch above serves the stale
		// copy or returns ResourceExhausted.
		var mintErr *ghinstallation.HTTPError
		if errors.As(err, &mintErr) && mintErr.Response != nil && !isMintRateLimit(mintErr.Response) &&
			mintErr.Response.StatusCode == http.StatusNotFound {
			staleTrustPolicies.Remove(tpKey)
			return "", backoff.Permanent(status.Errorf(codes.NotFound, "unable to find trust policy for %q", tpKey.identity))
		}
		if isTransient(err) {
			return "", err
		}
		return "", backoff.Permanent(status.Errorf(codes.NotFound, "unable to find trust policy for %q", tpKey.identity))
	}

	expBackoff := backoff.NewExponentialBackOff()
	expBackoff.InitialInterval = retryDelay
	raw, err := backoff.Retry(ctx, op, backoff.WithBackOff(expBackoff), backoff.WithMaxTries(maxRetry))
	if err != nil {
		// backoff returns the *PermanentError wrapper when the try limit and a
		// Permanent stop coincide on the last attempt; unwrap so the checks
		// below see the underlying error.
		var pe *backoff.PermanentError
		if errors.As(err, &pe) {
			err = pe.Unwrap()
		}
		// A deadline during a backoff sleep surfaces here as a raw context
		// error, not a gRPC status; report it as a context error rather than
		// as a GitHub transient. The flight maps it to Unavailable.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", status.FromContextError(err).Err()
		}
		// Permanent classifications are already gRPC status errors; a bare error
		// here is the transient class that exhausted its retries.
		if _, ok := status.FromError(err); ok {
			return "", err
		}
		// The cause stays in the log. The caller has not been checked against
		// the policy yet, and a failed token mint names the installation ID.
		clog.WarnContextf(ctx, "transient error fetching trust policy for %q: %v", tpKey.identity, err)
		return "", status.Errorf(codes.Unavailable, "transient error fetching trust policy for %q", tpKey.identity)
	}
	return raw, nil
}

// isContentsNotFound reports whether err is GitHub answering 404 to a contents
// read. A token-mint 404 is a *ghinstallation.HTTPError and does not match.
func isContentsNotFound(err error) bool {
	var ghErr *github.ErrorResponse
	return errors.As(err, &ghErr) && ghErr.Response != nil && ghErr.Response.StatusCode == http.StatusNotFound
}

// rereadNotFound re-reads a trust policy after a 404, waiting
// notFoundRereadDelays between tries. It returns the first result that is not
// a contents 404, or the last 404. The caller classifies whatever comes back
// exactly as it would a first read, so a 404 that persists still seeds the
// negative cache.
//
// It drops the stale copy before re-reading, as a first 404 always has
// (#1847): whatever the re-reads end in (a rate limit, a transient error, the
// read's deadline), nothing may serve a policy GitHub has just reported gone.
// A re-read that finds the policy adds it back through the caller's normal
// success path.
func rereadNotFound(ctx context.Context, tpKey cacheTrustPolicyKey, read func() (*github.RepositoryContent, error)) (*github.RepositoryContent, error) {
	// Peek, unlike Contains, ignores an entry that has expired but not yet
	// been swept, so known means "read within the last hour".
	_, wasKnown := staleTrustPolicies.Peek(tpKey)
	staleTrustPolicies.Remove(tpKey)
	known := strconv.FormatBool(wasKnown)
	clog.InfoContextf(ctx, "GitHub returned 404 for trust policy %s (read within the last hour: %s); re-reading", tpKey, known)
	var err error
	for i, delay := range notFoundRereadDelays {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			notFoundRereadTotal.WithLabelValues("error", known).Inc()
			return nil, ctx.Err()
		case <-timer.C:
		}
		var file *github.RepositoryContent
		file, err = read()
		if err == nil && file == nil {
			// The path is now a directory. The caller reports that as
			// NotFound, so don't count it as a recovery.
			notFoundRereadTotal.WithLabelValues("not_found", known).Inc()
			return nil, nil
		}
		if err == nil {
			clog.WarnContextf(ctx, "trust policy %s found on re-read %d after GitHub returned 404 (read within the last hour: %s)", tpKey, i+1, known)
			notFoundRereadTotal.WithLabelValues("recovered", known).Inc()
			return file, nil
		}
		if !isContentsNotFound(err) {
			notFoundRereadTotal.WithLabelValues("error", known).Inc()
			return nil, err
		}
	}
	clog.InfoContextf(ctx, "trust policy %s still not found after %d re-reads", tpKey, len(notFoundRereadDelays))
	notFoundRereadTotal.WithLabelValues("not_found", known).Inc()
	return nil, err
}

// isTransient reports whether err is a retriable, non-rate-limit failure from a
// trust policy fetch: a 5xx GitHub response, or a transport / token-creation
// error with no HTTP response at all. Context cancellation and deadline end the
// read outright, so they are deliberately excluded.
func isTransient(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var ghErr *github.ErrorResponse
	if errors.As(err, &ghErr) {
		return ghErr.Response != nil && ghErr.Response.StatusCode >= 500
	}
	// Installation-token creation surfaces as *ghinstallation.HTTPError, not a
	// go-github error. A permanent 401/404 (bad key, app not installed) must not
	// be retried; a 5xx mint failure is transient. So is a mint that got no
	// response at all: ghinstallation still returns an *HTTPError then, with a
	// nil Response and the cause (DNS, TLS, dial, a reset connection, or a
	// failed JWT signature) as RootCause (#1867).
	var httpErr *ghinstallation.HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.Response == nil || httpErr.Response.StatusCode >= 500
	}
	// No HTTP response at all: transport, DNS, or TLS.
	return true
}

// ExchangeRefreshToken implements pboidc.SecurityTokenServiceServer
func (s *sts) ExchangeRefreshToken(ctx context.Context, request *pboidc.ExchangeRefreshTokenRequest) (*pboidc.TokenPair, error) {
	return nil, status.Error(codes.Unimplemented, "octo-sts does not support refresh tokens")
}

func extractUserAgent(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	ua := md.Get("user-agent")
	return strings.Join(ua, " ")
}
