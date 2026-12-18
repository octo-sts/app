// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-github/v88/github"
	"github.com/octo-sts/app/pkg/octosts"
)

const (
	testedPolicy  = ".github/chainguard/deploy.sts.yaml"
	testedTests   = ".github/chainguard/deploy.sts.test.yaml"
	firstAttempts = `issuer: https://token.actions.githubusercontent.com
subject: repo:org/repo:ref:refs/heads/main
claim_pattern:
  run_attempt: "1"
permissions:
  contents: read
`
	passingTests = `tests:
- name: first attempt
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:org/repo:ref:refs/heads/main
    claims: {run_attempt: "1"}
  expect: allow
- name: re-run
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:org/repo:ref:refs/heads/main
    claims: {run_attempt: "2"}
  expect: deny
`
	// failingTests expects the policy to accept a re-run, which it refuses.
	failingTests = `tests:
- name: first attempt
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:org/repo:ref:refs/heads/main
    claims: {run_attempt: "1"}
  expect: allow
- name: re-run
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:org/repo:ref:refs/heads/main
    claims: {run_attempt: "2"}
  expect: allow
`
)

func TestPolicyTestPaths(t *testing.T) {
	dir := octosts.DefaultPolicyDir
	for _, tc := range []struct {
		path        string
		test        bool
		tracked     bool
		policy      string
		policyName  string
		validatedAs string
	}{
		{path: dir + "/deploy.sts.yaml", tracked: true, policyName: "deploy", validatedAs: dir + "/deploy.sts.yaml"},
		{path: dir + "/deploy.sts.test.yaml", test: true, tracked: true, policyName: "deploy", validatedAs: dir + "/deploy.sts.yaml"},
		{path: dir + "/nested/deploy.sts.test.yaml"},
		{path: "elsewhere/deploy.sts.test.yaml"},
		{path: dir + "/deploy.test.yaml"},
	} {
		if got := isPolicyTestPath(tc.path, dir); got != tc.test {
			t.Errorf("isPolicyTestPath(%q) = %v, want %v", tc.path, got, tc.test)
		}
		if got := isTrackedPath("repo", tc.path, ".github", dir); got != tc.tracked {
			t.Errorf("isTrackedPath(%q) = %v, want %v", tc.path, got, tc.tracked)
		}
		if !tc.tracked {
			continue
		}
		if got := policyName(tc.path); got != tc.policyName {
			t.Errorf("policyName(%q) = %q, want %q", tc.path, got, tc.policyName)
		}
		if got := pathsToValidate([]PolicyChange{{Path: tc.path, Action: PolicyUpdated}}); !slices.Equal(got, []string{tc.validatedAs}) {
			t.Errorf("pathsToValidate(%q) = %v, want [%s]", tc.path, got, tc.validatedAs)
		}
	}
	if got, want := policyTestPath(dir+"/deploy.sts.yaml"), dir+"/deploy.sts.test.yaml"; got != want {
		t.Errorf("policyTestPath() = %q, want %q", got, want)
	}
}

func TestPolicyChangesWithTestFiles(t *testing.T) {
	changes := []PolicyChange{
		{Path: ".github/chainguard/a.sts.yaml", Action: PolicyUpdated},
		{Path: ".github/chainguard/a.sts.test.yaml", Action: PolicyUpdated},
		{Path: ".github/chainguard/b.sts.test.yaml", Action: PolicyCreated},
		{Path: ".github/chainguard/c.sts.test.yaml", Action: PolicyDeleted},
	}
	if got, want := pathsToValidate(changes), []string{".github/chainguard/a.sts.yaml", ".github/chainguard/b.sts.yaml"}; !slices.Equal(got, want) {
		t.Errorf("pathsToValidate() = %v, want %v", got, want)
	}
	if deletesPolicy(changes) {
		t.Error("deletesPolicy() = true for a list whose only deletion is a test file")
	}
	if !deletesPolicy([]PolicyChange{{Path: ".github/chainguard/d.sts.yaml", Action: PolicyDeleted}}) {
		t.Error("deletesPolicy() = false for a list that deletes a policy")
	}
	if got := policyChangesOnly(changes); len(got) != 1 || got[0].Path != ".github/chainguard/a.sts.yaml" {
		t.Errorf("policyChangesOnly() = %v, want only the policy", got)
	}
}

func TestValidationTargetsSkipProbesOnlyForCompleteListings(t *testing.T) {
	snapshot := policiesPresent(map[string]string{
		".github/chainguard/a.sts.yaml":      "1",
		".github/chainguard/a.sts.test.yaml": "2",
		".github/chainguard/b.sts.yaml":      "3",
	})
	want := []policyFile{
		{path: ".github/chainguard/a.sts.yaml", repo: "r"},
		{path: ".github/chainguard/b.sts.yaml", repo: "r", untested: true},
	}
	if got := validationTargets(snapshot, "r"); !slices.Equal(got, want) {
		t.Errorf("validationTargets(snapshot) = %+v, want %+v", got, want)
	}

	// A diff says nothing about test files it does not touch.
	diff := []PolicyChange{{Path: ".github/chainguard/b.sts.yaml", Action: PolicyUpdated}}
	if got, want := validationTargets(diff, "r"), []policyFile{{path: ".github/chainguard/b.sts.yaml", repo: "r"}}; !slices.Equal(got, want) {
		t.Errorf("validationTargets(diff) = %+v, want %+v", got, want)
	}
}

// policyTestsServer serves file contents for owner foo, repo bar. A path
// missing from files answers 404, as GitHub does.
func policyTestsServer(t *testing.T, files map[string]string, changed []*github.CommitFile) (*Validator, *[]*github.CreateCheckRunOptions, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var checks []*github.CreateCheckRunOptions
	var reads []string
	client := forkCheckSuiteClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch path := r.URL.Path; {
		case path == "/api/v3/repos/foo/bar/compare/before...head":
			json.NewEncoder(w).Encode(&github.CommitsComparison{Files: changed})
		case strings.HasPrefix(path, "/api/v3/repos/foo/bar/contents/"):
			name := strings.TrimPrefix(path, "/api/v3/repos/foo/bar/contents/")
			reads = append(reads, name)
			raw, ok := files[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
				return
			}
			json.NewEncoder(w).Encode(&github.RepositoryContent{Type: new("file"), Encoding: new("base64"), Content: new(base64.StdEncoding.EncodeToString([]byte(raw)))})
		case path == "/api/v3/repos/foo/bar/check-runs" && r.Method == http.MethodPost:
			opts := new(github.CreateCheckRunOptions)
			if err := json.NewDecoder(r.Body).Decode(opts); err != nil {
				t.Error(err)
			}
			checks = append(checks, opts)
			json.NewEncoder(w).Encode(&github.CheckRun{})
		default:
			t.Errorf("unexpected API call %s %s", r.Method, path)
			http.NotFound(w, r)
		}
	}))
	return &Validator{Transport: client}, &checks, &reads
}

func policyTestsCheckSuite() *github.CheckSuiteEvent {
	return &github.CheckSuiteEvent{
		Action:       new("requested"),
		Installation: &github.Installation{ID: new(int64(1111))},
		Repo:         &github.Repository{Owner: &github.User{Login: new("foo")}, Name: new("bar"), DefaultBranch: new("main")},
		CheckSuite:   &github.CheckSuite{HeadSHA: new("head"), BeforeSHA: new("before"), HeadBranch: new("feature")},
	}
}

func TestCheckSuiteRunsPolicyTests(t *testing.T) {
	for _, tc := range []struct {
		name        string
		files       map[string]string
		changed     []string
		conclusion  string
		wantSummary []string
		wantReads   []string
	}{{
		name:       "passing tests beside a changed policy",
		files:      map[string]string{testedPolicy: firstAttempts, testedTests: passingTests},
		changed:    []string{testedPolicy},
		conclusion: "success",
		wantReads:  []string{testedPolicy, testedTests},
	}, {
		name:        "failing tests beside a changed policy",
		files:       map[string]string{testedPolicy: firstAttempts, testedTests: failingTests},
		changed:     []string{testedPolicy},
		conclusion:  "failure",
		wantSummary: []string{testedTests, "1 of 2 trust policy tests failed", `test "re-run": expected allow, but the policy refuses the token`},
		wantReads:   []string{testedPolicy, testedTests},
	}, {
		name:        "a change to the tests alone runs them",
		files:       map[string]string{testedPolicy: firstAttempts, testedTests: failingTests},
		changed:     []string{testedTests},
		conclusion:  "failure",
		wantSummary: []string{`test "re-run"`},
		wantReads:   []string{testedPolicy, testedTests},
	}, {
		name:       "a policy and its tests changed together are read once",
		files:      map[string]string{testedPolicy: firstAttempts, testedTests: passingTests},
		changed:    []string{testedPolicy, testedTests},
		conclusion: "success",
		wantReads:  []string{testedPolicy, testedTests},
	}, {
		name:       "a policy without tests",
		files:      map[string]string{testedPolicy: firstAttempts},
		changed:    []string{testedPolicy},
		conclusion: "success",
		wantReads:  []string{testedPolicy, testedTests},
	}, {
		name:        "a malformed test file",
		files:       map[string]string{testedPolicy: firstAttempts, testedTests: "tests:\n- name: a\n  expect: maybe\n"},
		changed:     []string{testedTests},
		conclusion:  "failure",
		wantSummary: []string{testedTests, "expect must be"},
		wantReads:   []string{testedPolicy, testedTests},
	}, {
		name:        "tests for a policy that does not exist",
		files:       map[string]string{testedTests: passingTests},
		changed:     []string{testedTests},
		conclusion:  "failure",
		wantSummary: []string{testedPolicy},
		wantReads:   []string{testedPolicy},
	}, {
		name:        "tests do not run against a policy that fails to parse",
		files:       map[string]string{testedPolicy: "issuer: https://token.actions.githubusercontent.com\n", testedTests: passingTests},
		changed:     []string{testedPolicy},
		conclusion:  "failure",
		wantSummary: []string{testedPolicy},
		wantReads:   []string{testedPolicy},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			changed := make([]*github.CommitFile, 0, len(tc.changed))
			for _, path := range tc.changed {
				changed = append(changed, &github.CommitFile{Filename: new(path), Status: new("modified")})
			}
			v, checks, reads := policyTestsServer(t, tc.files, changed)
			if _, err := v.handleCheckSuite(context.Background(), policyTestsCheckSuite()); err != nil {
				t.Fatalf("handleCheckSuite() = %v", err)
			}
			if len(*checks) != 1 {
				t.Fatalf("posted %d check runs, want 1", len(*checks))
			}
			cr := (*checks)[0]
			if cr.GetConclusion() != tc.conclusion {
				t.Errorf("conclusion = %q, want %q (summary: %s)", cr.GetConclusion(), tc.conclusion, cr.GetOutput().GetSummary())
			}
			for _, want := range tc.wantSummary {
				if !strings.Contains(cr.GetOutput().GetSummary(), want) {
					t.Errorf("summary = %q, want it to contain %q", cr.GetOutput().GetSummary(), want)
				}
			}
			if strings.Contains(cr.GetOutput().GetSummary(), `"first attempt"`) {
				t.Errorf("summary = %q, reports a test that passed", cr.GetOutput().GetSummary())
			}
			if !slices.Equal(*reads, tc.wantReads) {
				t.Errorf("read %v, want %v", *reads, tc.wantReads)
			}
		})
	}
}

// TestPolicyTestFailureIsNotThePolicyVerdict pins that failing tests fail the
// check run but leave the policy's own verdict valid: the policy parsed, and
// token exchange will apply it, which is what the audit stream must record.
func TestPolicyTestFailureIsNotThePolicyVerdict(t *testing.T) {
	v, _, _ := policyTestsServer(t, map[string]string{testedPolicy: firstAttempts, testedTests: failingTests}, nil)
	client, err := v.clientForInstallation(1111)
	if err != nil {
		t.Fatal(err)
	}
	results, err := validatePolicyFiles(context.Background(), client, "foo", "bar", "head", []policyFile{{path: testedPolicy, repo: "bar"}}, ".github", octosts.DefaultPolicyDir)
	if err == nil || !strings.Contains(err.Error(), "trust policy tests failed") {
		t.Errorf("validatePolicyFiles() error = %v, want the test failure", err)
	}
	if verdict, ok := results[testedPolicy]; !ok || verdict != nil {
		t.Errorf("verdict for %s = %v (present %v), want a valid policy", testedPolicy, verdict, ok)
	}
}

func TestUntestedPolicyIsNotProbed(t *testing.T) {
	v, _, reads := policyTestsServer(t, map[string]string{testedPolicy: firstAttempts, testedTests: failingTests}, nil)
	client, err := v.clientForInstallation(1111)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validatePolicyFiles(context.Background(), client, "foo", "bar", "head", []policyFile{{path: testedPolicy, repo: "bar", untested: true}}, ".github", octosts.DefaultPolicyDir); err != nil {
		t.Errorf("validatePolicyFiles() = %v", err)
	}
	if !slices.Equal(*reads, []string{testedPolicy}) {
		t.Errorf("read %v, want only the policy", *reads)
	}

	// A second listing of the same policy without that knowledge wins.
	*reads = nil
	if _, err := validatePolicyFiles(context.Background(), client, "foo", "bar", "head", []policyFile{
		{path: testedPolicy, repo: "bar", untested: true},
		{path: testedPolicy, repo: "bar"},
	}, ".github", octosts.DefaultPolicyDir); err == nil {
		t.Error("validatePolicyFiles() = nil, want the failing tests to run")
	}
}

func TestOrgPolicyRunsTests(t *testing.T) {
	orgPolicy := firstAttempts + "repositories:\n  - app\n"
	v, _, _ := policyTestsServer(t, map[string]string{testedPolicy: orgPolicy, testedTests: failingTests}, nil)
	client, err := v.clientForInstallation(1111)
	if err != nil {
		t.Fatal(err)
	}
	// Read from foo/bar but classified as the organization policy repository.
	if _, err := validatePolicyFiles(context.Background(), client, "foo", "bar", "head", []policyFile{{path: testedPolicy, repo: ".github"}}, ".github", octosts.DefaultPolicyDir); err == nil || !strings.Contains(err.Error(), `test "re-run"`) {
		t.Errorf("validatePolicyFiles() = %v, want the failing org policy test", err)
	}
}
