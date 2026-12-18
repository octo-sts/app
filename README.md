# `octo-sts`: an STS for GitHub

This repository holds a GitHub App called `octo-sts` that acts like a Security
Token Service (STS) for the GitHub API. Using this App, workloads running
essentially anywhere that can produce OIDC tokens can federate with this App's
STS API in order to produce short-lived tokens for interacting with GitHub.

**_The ultimate goal of this App is to wholly eliminate the need for GitHub
Personal Access Tokens (aka PATs)._**

The original [blog post](https://www.chainguard.dev/unchained/the-end-of-github-pats-you-cant-leak-what-you-dont-have) and the page on [Chainguard Academy](https://edu.chainguard.dev/open-source/octo-sts/overview/).

## Getting started

1. [Install the `octo-sts` App](https://github.com/apps/octo-sts/installations/new)
   into your organization (or user account) and grant it access to the
   repositories your workloads need to interact with.
2. Check a [trust policy](#the-trust-policy) into
   `.github/chainguard/{name}.sts.yaml` in the repository (or in the
   organization's `.github` repository for org-level policies).
3. [Federate a token](#federating-a-token) from your workload. In GitHub
   Actions, use [`octo-sts/action`](https://github.com/octo-sts/action):

   ```yaml
   permissions:
     id-token: write

   steps:
     - uses: octo-sts/action@f603d3be9d8dd9871a265776e625a27b00effe05 # v1.1.1
       id: octo-sts
       with:
         scope: my-org/my-repo
         identity: my-policy
     - run: gh issue list -R my-org/my-repo
       env:
         GH_TOKEN: ${{ steps.octo-sts.outputs.token }}
   ```

## Setting up workload trust

For the App to produce credentials that work with resources in your organization
it must be [installed](https://github.com/apps/octo-sts/installations/new) into
the organization and have access to any repositories
that you will want workloads to be able to interact with. Unfortunately due to
limitations with GitHub Apps, the App must ask for a superset of the permissions
needed for federation, so the full set of permissions the App requests will be
large, but with one exception (`contents: read` reading policy files) the App
only creates tokens with these scopes based on the "trust policies" you have
configured.

### Organizations with an IP allow list

The hosted service at `octo-sts.dev` does not support GitHub organizations that
enforce an [IP allow list](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/managing-allowed-ip-addresses-for-your-organization).
The hosted service reaches GitHub from shared cloud IP addresses that change
over time, so you cannot add them to an allow list. GitHub rejects its requests,
and token exchanges fail with a 403 and
`GitHub denied access to <org> (403): check the org's IP allow list, or whether the octo-sts installation is suspended`.
This diagnostic also covers token minting for trust policy reads and the final
exchange token when the organization trusted-issuer lookup is cached. Trust
policy permission denials are cached for up to one minute to avoid repeated
requests. Responses carrying rate-limit markers are not permission denials: a
rate-limited trust policy read serves the last known copy if there is one, and
otherwise tries another App before returning a 429.

These organizations should self-host octo-sts with their own GitHub App and a
static egress IP, then add that IP to the allow list. The Terraform module in
[`modules/app`](./modules/app) is a starting point, but it hard-codes
`egress = "PRIVATE_RANGES_ONLY"`, so GitHub traffic does not use your network.
A static egress IP means changing the module to `ALL_TRAFFIC` egress and adding
Cloud NAT. See
[#1818](https://github.com/octo-sts/app/issues/1818) for details.

### The Trust Policy

Trust policies are checked into `.github/chainguard/{name}.sts.yaml` (the
directory is configurable for self-hosted deployments; see
[`OCTOSTS_POLICY_DIR`](#custom-policy-directory-octosts_policy_dir)), and
consist of a few key parts:

1. The claim matching criteria for federation,
2. The permissions to grant the identity, and
3. (for Org-level policies) The list of repositories to grant access.

Here is a simple example that allows the GitHub actions workflows in
`chainguard-dev/foo` running on the `main` branch to read the repo contents and
interact with issues:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.TrustPolicy.json

issuer: https://token.actions.githubusercontent.com
subject: repo:chainguard-dev/foo:ref:refs/heads/main

permissions:
  contents: read
  issues: write
```

The same policy with GitHub's
[immutable subject claims](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims),
which embed the owner and repository IDs in the subject
(`repo:<owner>@<owner-id>/<repo>@<repo-id>:...`):

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.TrustPolicy.json

issuer: https://token.actions.githubusercontent.com
subject: repo:chainguard-dev@87436699/foo@123456789:ref:refs/heads/main

permissions:
  contents: read
  issues: write
```

Unlike the name-only subject, an immutable subject cannot be matched by a
different organization or repository that later takes over the same name, so
we recommend it for GitHub Actions trust policies.

Which form a repository's tokens carry depends on the repository. Per GitHub's
[changelog](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/),
repositories created, renamed or transferred after July 15, 2026 use immutable
subject claims by default. Older repositories keep the name-only subject
(`repo:<owner>/<repo>:...`) until someone opts in, so a policy written for one
form does not match tokens of the other and the token exchange fails. To check
or change the setting for a repository, open its
`https://github.com/<owner>/<repo>/settings/actions/oidc-configuration` page
and check **Use immutable subject claim**. The page also shows the exact
**Default subject claim prefix** (for example
`repo:chainguard-dev@87436699/foo@123456789`) to use in your trust policy.

The Trust Policy can also match the issuer, subject, and even custom claims with
regular expressions. For example:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.TrustPolicy.json

issuer: https://accounts.google.com
subject_pattern: "[0-9]+"
claim_pattern:
  email: ".*@chainguard.dev"

permissions:
  contents: read
```

This policy will allow OIDC tokens from Google accounts of folks with a
Chainguard email address to federate and read the repo contents.

Every pattern is matched against the whole value: `subject_pattern: "[0-9]+"`
accepts `123` but not `123x`, and `refs/heads/main|refs/heads/develop` accepts
exactly those two refs. Do not add `^` or `$` yourself.

#### Scoping org-level policies by repository ID

An org-level policy can name its repositories by ID with `repository_ids`
instead of by name with `repositories`. A policy sets at most one of the two.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.OrgTrustPolicy.json

issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:chainguard-dev/[^:]+:ref:refs/heads/main"
claim_pattern:
  repository_id: "123456789"

permissions:
  contents: read

repository_ids:
  - 123456789 # chainguard-dev/foo
```

With [immutable subject claims](#the-trust-policy), the subject carries the
repository ID, so an exact `subject` can name the repository instead:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.OrgTrustPolicy.json

issuer: https://token.actions.githubusercontent.com
subject: repo:chainguard-dev@87436699/foo@123456789:ref:refs/heads/main

permissions:
  contents: read

repository_ids:
  - 123456789 # chainguard-dev/foo
```

IDs keep a policy working across a repository rename, and a repository
recreated under a deleted one's name does not inherit its access. Get an ID with
`gh api repos/{owner}/{repo} --jq .id`.

To rename a repository scoped by name, rename it first, then update
`repositories` right away. Adding the new name ahead of the rename breaks the
policy: GitHub refuses the whole token request while any listed repository does
not exist. Patterns on the repository name, such as `subject`, change on rename
too, including immutable subjects, which keep the owner and repository names
next to their IDs. Matching the `repository_id` claim, as above, avoids that.

#### Scoping org-level policies to the caller's repository

Set `caller_repository: true` to share an org-level policy across approved
GitHub Actions callers while limiting each issued token to its caller's own
repository. Octo STS takes the repository ID from the verified token's
`repository_id` claim after checking the trust policy; no per-repository policy
records are needed.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.OrgTrustPolicy.json

issuer: https://token.actions.githubusercontent.com
subject_pattern: "repo:example-org/[A-Za-z0-9_-][^:]*:.*"
claim_pattern:
  repository_owner_id: "123456"
  ref: "refs/heads/main"
  job_workflow_ref: "example-org/automation/\\.github/workflows/release\\.yaml@refs/heads/main"
permissions:
  contents: write
caller_repository: true
```

Keep this policy in the org's policy repository and request an org scope, such
as `scope: example-org`. Use a trusted issuer and restrict the owner ID and
approved workflow explicitly. The App must have access to both the policy
repository and the caller repository. Exclude the policy repository and other
privileged repositories from the caller pattern; the example excludes
dot-prefixed repository names, including `.github`.

`caller_repository` requires an exact `issuer` and a `repository_owner_id` claim
pattern; it cannot be combined with `issuer_pattern`, `repositories`, or
`repository_ids`. Configure the exact GitHub Actions issuer for your GitHub
instance (including GHES or enterprise-scoped issuers). An exact issuer alone
does not prove the claims came from GitHub: trusting another issuer permits it
to supply arbitrary repository IDs. Missing or invalid repository IDs are
denied. Use static `repository_ids` for policies that need cross-repository
access, such as deployments.

#### Testing a trust policy

A trust policy can carry tests: tokens it must accept and tokens it must refuse.
Put them in `{name}.sts.test.yaml` beside `{name}.sts.yaml`. The
`Trust Policy Validation` check runs them whenever the policy or its tests
change, and fails if any token is not handled as the test expects. The tests
catch a change that widens or narrows a policy by mistake, such as a pattern
that stops refusing re-runs.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.TrustPolicyTests.json

tests:
- name: first attempt on main
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:example-org/foo:ref:refs/heads/main
    claims:
      run_attempt: "1"
  expect: allow
- name: re-run on main
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:example-org/foo:ref:refs/heads/main
    claims:
      run_attempt: "2"
  expect: deny
- name: token without run_attempt
  token:
    issuer: https://token.actions.githubusercontent.com
    subject: repo:example-org/foo:ref:refs/heads/main
  expect: deny
```

These tests match a policy with `claim_pattern: {run_attempt: "1"}`. A test
checks the token against the policy's `issuer`, `subject`, `audience` and
`claim_pattern` rules, the same way token exchange does. It does not cover
[trusted token issuers](#organization-trusted-token-issuers),
[`OCTOSTS_ALLOWED_ISSUERS`](#restricting-issuers-octosts_allowed_issuers) or app
selection, which depend on the deployment rather than the policy.

- Write claim values as the provider sends them. GitHub sends `run_attempt` as
  the string `"1"`. An unquoted `1` is a number, which a `claim_pattern`
  refuses.
- `audience` is optional. When a test omits it, the policy's audience rule is
  not checked. A test may name an audience only if the policy sets `audience` or
  `audience_pattern`. Without them, the policy accepts the octo-sts domain it is
  served from, and the policy file does not name that domain.
- Set `iss`, `sub` and `aud` with `issuer`, `subject` and `audience`, not under
  `claims`. A `claim_pattern` on them sees those values.
- A failing test fails the check run. It does not stop token exchange from
  applying the policy.

#### Autocomplete

[JSONSchemas](https://json-schema.org/) are available to aid in IDE autocompletion:

- [TrustPolicy](./pkg/octosts/octosts.TrustPolicy.json)
- [OrgTrustPolicy](pkg/octosts/octosts.OrgTrustPolicy.json)
- [OrgTrustedIssuers](pkg/octosts/octosts.OrgTrustedIssuers.json)
- [TrustPolicyTests](pkg/octosts/octosts.TrustPolicyTests.json)

##### VSCode

We recommend using [vscode-yaml](https://github.com/redhat-developer/vscode-yaml?tab=readme-ov-file).
This will read the `# yaml-language-server: $schema=...` header and provide code completion.

### Organization Trusted Token Issuers

An organization restricts which OIDC issuers can federate with its repositories.
Add `<ORG_POLICY_REPO>/.github/chainguard/trusted-token-issuers.yaml` to the
organization's policy repository (`.github` by default; see `ORG_POLICY_REPO`
below). octo-sts rejects a token with an issuer that the file does not permit.
It rejects the token before it reads the trust policy.

#### Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `ORG_POLICY_REPO` | `.github` | Repository within the organization that holds the org-issuer allowlist. Must exist and be accessible to the App before enforcement takes effect. |

> **Warning: migration hazard.** If you set `ORG_POLICY_REPO=my-policies` while
> the allowlist is still in `.github`, octo-sts reads `my-policies` instead.
> That file does not exist yet, so the read returns 404. A 404 is treated as
> "no allowlist" — meaning **all issuers are permitted** for that organization,
> silently. Create or move the allowlist into the new repository and protect it
> **before** flipping `ORG_POLICY_REPO`.

> **Note: two-binary config skew.** The exchange service and the webhook
> validator each read `ORG_POLICY_REPO` from their own deployment config. If
> you set `ORG_POLICY_REPO` on only one of the two, the webhook validates a
> different repository than the exchange enforces. Update both deployments
> together.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.OrgTrustedIssuers.json

# "enforce" (the default) rejects a token that the allowlist does not permit.
# "audit" permits them and records each one the allowlist rejects.
mode: enforce

# octo-sts matches these exactly. A trailing slash makes a different issuer.
issuers:
  - https://token.actions.githubusercontent.com
  - https://accounts.google.com

# octo-sts matches these as anchored regexps against the whole issuer URL.
# Escape a literal dot. octo-sts rejects a wildcard that can match "/".
issuer_patterns:
  - https://oidc\.eks\.[a-z0-9-]+\.amazonaws\.com/id/[A-Z0-9]+
```

octo-sts matches an entry in `issuers` exactly. It matches an entry in
`issuer_patterns` as an anchored regular expression against the whole issuer URL.
An issuer passes if it matches either list. Matching is case-sensitive, so write
the scheme and the host in lowercase.

**octo-sts rejects a pattern that can match `/`.** The `/` character separates the
host from the path. A pattern that matches `/` can therefore reach past the host.
Anchors at both ends do not prevent this, because a pattern can stay loose in the
middle.

octo-sts parses each pattern with the same parser that Go's `regexp` package uses.
It then applies two rules:

- It rejects a character class or a `.` that can match `/`, at any position. This
  covers `\S`, `[^\n]`, `[[:ascii:]]` and a range such as `[.-9]`.
- It rejects a literal `/` inside a repetition, an optional group, or an
  alternation. A group such as `([a-z0-9.-]+/)*` repeats across separators.

A literal `/` at a fixed position is correct. Every issuer with a path has one.

These rules catch a common mistake: a pattern that spans into another domain.
`https://.*.example.com` reads as "any subdomain of example.com". It also permits
`https://evil.attacker-example.com`, because the unescaped `.` before `example`
matches `-`. It also permits `https://totally-evil.com/x.example.com`, where an
attacker controls the whole host.

Write a literal dot as `\.`. Give an explicit character class for the part that
varies. `https://[a-z0-9-]+\.example\.com` expresses "subdomains of example.com",
and octo-sts accepts it. The error message names the pattern that failed.

Write a path one segment at a time, with literal separators. Use
`https://example\.com/realms/[a-z0-9-]+`. Do not use
`https://example\.com/[a-z0-9/-]+`. octo-sts deliberately gives you no way to match
a path of variable depth.

**This is a best-effort guard, not a guarantee.** It catches accidents. It does not
stop a determined author. Write your patterns as narrowly as you can. An
organization owner writes this file, and the control serves that owner. An
over-broad pattern is therefore an unwise choice, not an attack.

**No file means no restriction.** An organization that adds no file sees no change.

#### Rolling it out

1. Commit the file with `mode: audit`. octo-sts rejects nothing in audit mode.
2. Read the logs and the exchange events. octo-sts records each token that the
   allowlist does not permit.
3. Check that your list is complete.
4. Remove the `mode` line to enforce.

Audit mode does not protect you against a broken file or a failed lookup.

#### Requirement: the App must be able to read the policy repository

octo-sts reads the allowlist with a short-lived `contents: read` token. The token
is scoped to the `ORG_POLICY_REPO` repository (`.github` by default).
**Enforcement silently does not apply if octo-sts cannot read that repository.**
The most common cause is an App that is installed on selected repositories only.

octo-sts cannot report which cause it hit. GitHub answers a token request for an
inaccessible repository with one 422 status. That status does not separate "the
repository does not exist" from "you do not have access".

Grant the App access to the policy repository before you rely on this control.

#### When the lookup fails

| Situation | Result |
| --- | --- |
| File absent | octo-sts permits all issuers |
| No App can read `ORG_POLICY_REPO` | octo-sts permits all issuers and logs a warning. It first re-reads the installation list from GitHub, without its local cache. See effect 4 below |
| Rate limited, or GitHub unavailable | octo-sts uses the last known good allowlist. If there is none, it rejects the exchange |
| File present but invalid | octo-sts uses the last known good allowlist. If there is none, it rejects every exchange in the organization |

This caching creates four timing effects.

1. After you *narrow* the allowlist, octo-sts can still serve the previous, broader
   list for up to one hour. This happens whenever GitHub returns an error.
2. After you *fix* an invalid file, rejections can continue for up to five minutes.
   The cached result must expire first.
3. When you *enable* the allowlist, octo-sts can permit all issuers for up to one
   hour.
4. After you install the App, enforcement can take a few minutes to start.

Plan for effect 3. "No file" is itself a valid last known good state. An
organization that adds its **first** allowlist during a GitHub incident can
therefore keep permitting all issuers for up to one hour. This behavior is
deliberate. It keeps the organizations that do not use this feature working through
the incident. One successful read replaces the state. Check that enforcement
started. Do not assume it started.

Effect 4 has a different cause. Before octo-sts concludes that no installation can
read the policy repository, it re-reads the installation list from GitHub without
its local cache. GitHub does not list a new installation at once. octo-sts cannot
see an installation that GitHub has not yet propagated.

#### Hardening

This control is only as strong as write access to the policy repository.

- **Create the policy repository before you need it.** GitHub does not reserve
  repository names. In an organization without this repository, any member who can
  create a repository becomes the sole author of this control. Restrict who can
  create repositories.

- **Protect the default branch of the policy repository.** Make the
  `Trust Policy Validation` check a **required** status check. The check validates
  this file on every pull request. It only reports. It blocks nothing until you make
  it required. When a push changes no trust policy, the check still reports success
  with the title `No trust policy changes.`, so the required check is present on
  every pull request head. Outside the policy repository, this no-change result is
  off by default, because it adds API calls to every pull request sync. A
  self-hosted deployment can turn it on with `OCTOSTS_NO_CHANGE_CHECK_RUNS=true`;
  it then appears in repositories that have trust policies under
  `.github/chainguard`.

- **Add a CODEOWNERS entry** for the file.

- **Scope organization-level trust policies with `repositories:`.** An
  organization-level policy that grants `contents: write` without a `repositories:`
  restriction covers every repository the installation can see. That includes the
  policy repository. A federated identity can then rewrite the allowlist that
  constrains it. Any permission that writes, renames, or deletes the allowlist file
  defeats this control. **Deletion of the file fails open.**

- **`.github-private` is not consulted.** The file must live in `ORG_POLICY_REPO`.

### Federating a token

The GitHub App implements the Chainguard `SecurityTokenService` GRPC service
definition [here](https://github.com/chainguard-dev/sdk/blob/main/proto/platform/oidc/v1/oidc.platform.proto#L13-L28).

If a `${TOKEN}` suitable for federation is sent like so:

```
curl -H "Authorization: Bearer ${TOKEN}" \
  "https://octo-sts.dev/sts/exchange?scope=${REPO}&identity=${NAME}"
```

The App will attempt to load the trust policy from
`.github/chainguard/${NAME}.sts.yaml` from `${REPO}` and if the provided `${TOKEN}`
satisfies those rules, it will return a token with the permissions in the trust
policy.

### Release cadence

We cut a release when there is a bug fix or feature to ship. Changes reach
each environment as follows:

- Merging to `main` deploys staging.
- Pushing a `v*` tag publishes the container images.
- Publishing a release (not a pre-release) for a `vX.Y.Z` tag deploys
  production. Pre-releases and tag pushes without a published release do not
  deploy.
- To roll back production, run the `deploy-prod.yaml` workflow manually against
  the previous version tag.

### Terraform provider upgrades

The staging and production Terraform roots use Google providers `>= 8.7.0,
< 9.0.0`. Their `serverless-gclb` modules explicitly set `EXTERNAL` on both
backend services and forwarding rules to retain the existing Classic load
balancers. Google provider v8 defaults an unspecified backend scheme to
`EXTERNAL_MANAGED`, which requires a separate load balancer migration.

Keep the load balancer module and provider requirements compatible when
updating dependencies: `serverless-gclb` 1.0.2 did not pass the backend scheme
through to the resource, while 1.72.0 does. Before deploying an upgrade, review
the plan for backend or forwarding rule scheme changes and replacements.
`terraform validate` alone cannot establish that an upgrade preserves live
resources.

### Container images

For self-hosting, container images are published to
`ghcr.io/octo-sts/app` and `ghcr.io/octo-sts/webhook`. A release tagged `vX.Y.Z`
is pushed as `X.Y.Z` and `latest`.

Images are signed keylessly with [cosign](https://github.com/sigstore/cosign),
using the GitHub Actions workflow that built them as the signing identity. Verify
one before use:

```shell
cosign verify \
  --certificate-identity-regexp '^https://github\.com/octo-sts/app/\.github/workflows/container\.yaml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/octo-sts/app:latest
```

### Multi-App Routing

When multiple GitHub Apps are configured (`GITHUB_APP_IDS` has more than one
entry), OctoSTS distributes token exchanges across installations using
capacity-aware fairshare routing. Trust policies with `checks: write` require
sticky routing — the same `(scope, identity)` pair must always receive a token
from the same installation because GitHub check runs can only be updated by the
app that created them.

#### Sticky Store

The sticky store persists these `(scope, identity) -> installation` mappings so
they survive process restarts and deploys. Without it, checks:write policies fall
back to round-robin (non-sticky) routing which may break check-run updates.

When the store is configured but a read fails, a checks:write exchange fails
with `Unavailable` rather than picking an installation without the mapping, so
callers retry instead of getting a token from a different App. A failed write
only logs a warning, because the exchange already has its installation. Both are
counted in `octosts_sticky_store_errors_total{op="get"|"put"}`.

When GitHub refuses the mapped installation a token (422: it cannot see the
repositories the token is for), the exchange tries the pool's other
installations and moves the mapping to the first that mints. Policies with an
`app` or `app_pattern` pin are not moved.

**Firestore backend** (recommended for GCP deployments):

| Variable | Default | Description |
|----------|---------|-------------|
| `OCTOSTS_STICKY_STORE` | (empty) | Set to `firestore` to enable |
| `OCTOSTS_STICKY_STORE_FIRESTORE_PROJECT` | running GCP project | Firestore GCP project |
| `OCTOSTS_STICKY_STORE_FIRESTORE_COLLECTION` | `sticky-routes` | Firestore collection name |
| `OCTOSTS_STICKY_STORE_FIRESTORE_TTL` | `1h` | TTL for inactive mappings |

**DynamoDB backend** (recommended for AWS deployments):

| Variable | Default | Description |
|----------|---------|-------------|
| `OCTOSTS_STICKY_STORE` | (empty) | Set to `dynamodb` to enable |
| `OCTOSTS_STICKY_STORE_DYNAMODB_TABLE` | (required) | DynamoDB table name |
| `OCTOSTS_STICKY_STORE_DYNAMODB_TTL` | `1h` | TTL for inactive mappings |

AWS credentials and region are resolved from the standard SDK chain
(`AWS_REGION`, `AWS_PROFILE`, instance/task roles, etc.). The table must be
provisioned ahead of time with a string partition key named `id`, and the
service needs `dynamodb:GetItem`, `dynamodb:PutItem`, and `dynamodb:UpdateItem`
on it.

> **TTL must be enabled on the `expire_at` attribute.** OctoSTS writes a Unix
> epoch timestamp to `expire_at` and relies on DynamoDB's native TTL to delete
> stale items. Reads treat an item whose `expire_at` has passed as a miss,
> since DynamoDB deletes expired items asynchronously and keeps returning them
> until then. OctoSTS does not verify the table's TTL configuration. If TTL is
> not enabled, nothing fails and routing still expires on time, but stale items
> are never deleted and the table grows without bound. Enable it with:
>
> ```shell
> aws dynamodb update-time-to-live \
>   --table-name "$OCTOSTS_STICKY_STORE_DYNAMODB_TABLE" \
>   --time-to-live-specification "Enabled=true, AttributeName=expire_at"
> ```

Active mappings have their TTL refreshed on every use, so they never expire.
Only mappings unused for the TTL duration are automatically cleaned up.

Single-app deployments (`GITHUB_APP_IDS` has one entry) do not need sticky
routing and can ignore these settings.

#### Multi-Org Routing (`APP_CONFIG_FILE`)

By default the Apps in `GITHUB_APP_IDS` / `KMS_KEYS` form a single flat pool
that serves every org. To assign dedicated Apps to specific GitHub
organizations — e.g. to use different credential types per org — point
`APP_CONFIG_FILE` at a YAML file that maps orgs to their App pools:

```yaml
orgs:
  # A dedicated pool for org-a (two Apps, KMS credentials).
  - name: org-a
    org_policy_only: true
    apps:
      - app_id: 111
        kms_key: projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1
      - app_id: 112
        kms_key: projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/2

  # A dedicated pool for org-b using an injected PEM instead of KMS.
  - name: org-b
    apps:
      - app_id: 222
        private_key: ${ORG_B_APP_PEM}

  # Optional catch-all: "*" serves any org not listed above.
  - name: "*"
    apps:
      - app_id: 999
        private_key_file: /etc/octo-sts/keys/fallback.pem
```

Each app sets **exactly one** credential source:

| Field | Description |
|-------|-------------|
| `kms_key` | KMS key identifier, interpreted per `KMS_PROVIDER` (default `gcp`; also `aws`, `akv`) |
| `private_key` | An inline PEM |
| `private_key_file` | Path to a PEM file |

String values support `${VAR}` expansion from the process environment. Only
the braced form expands — bare `$VAR` references and literal `$` characters
pass through unchanged (so PEMs and values containing `$` are safe).

Notes:

- When `APP_CONFIG_FILE` is set, the legacy `GITHUB_APP_IDS` / `KMS_KEYS` env
  vars are ignored.
- A request for an org with no matching pool and no `"*"` fallback is rejected
  (fail closed), not served by an arbitrary App.
- With `APP_CONFIG_FILE` unset, behavior is unchanged (a single flat pool
  serving every org).
- Each org's pool does its own capacity-aware routing, and the sticky store
  settings above apply across all pools — configure the sticky store if any
  org has more than one App and uses `checks: write` policies.
- If you deploy with the bundled terraform module, set `org_name` on each
  entry in `github_apps` and the module generates this config for you. Setting
  `org_name` on any app requires it on all of them (use `"*"` for a fallback
  pool), and every app needs a KMS key (`key_version > 0`); both are enforced
  at `terraform plan` time.

#### App Pinning (trust policy `app` / `app_pattern`)

By default a multi-App pool load-balances exchanges across its installations.
Some workloads need one *specific* App — different permission grants, a
dedicated rate limit, or deterministic check-run ownership. A trust policy can
pin the App that mints its tokens:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/octo-sts/app/refs/heads/main/pkg/octosts/octosts.TrustPolicy.json
issuer: https://token.actions.githubusercontent.com
subject: repo:my-org/my-repo:ref:refs/heads/main
# or, with immutable subject claims:
# subject: repo:my-org@12345678/my-repo@123456789:ref:refs/heads/main

permissions:
  contents: read
  checks: write

# Exactly one of:
app: reviewer-bot     # a configured app name, or a numeric app ID
# app_pattern: ci-.*  # route among all apps whose name matches (anchored)
```

Apps are named with the optional `app_name` field in `APP_CONFIG_FILE`
entries:

```yaml
orgs:
  - name: org-a
    apps:
      - app_id: 111
        app_name: reviewer-bot
        kms_key: projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1
```

Unnamed apps (and legacy `GITHUB_APP_IDS` deployments) can still be pinned by
numeric app ID. Names must be unique and non-numeric; with the terraform
module, set `app_name` on `github_apps` entries — uniqueness, non-numeric
names, and the org-mode requirement are enforced at `terraform plan` time.

Routing semantics:

- Selection precedence is: policy pin, then the sticky mapping (for
  `checks: write`), then the installation that read the policy. Policies
  without a pin behave exactly as before.
- `app` selects one App from the target organization's pool. `app_pattern`
  selects apps in that pool whose names match the anchored regexp;
  exchanges then use the same
  capacity-aware selection as unpinned routing. Policies with `checks: write`
  instead pick deterministically within the matched set, independent of App
  configuration order — with or without a sticky store — so check-run
  ownership stays on one App.
- Pins fail closed with `FailedPrecondition` rather than silently re-routing:
  an unknown name or ID, a pattern matching no configured app, or a pinned
  App not installed on the target org all reject the exchange. A newly
  installed App is picked up within about a minute.
- With `OCTOSTS_REQUIRE_APP_PIN=true` on the exchange service, a policy that
  sets neither `app` nor `app_pattern` is rejected with `FailedPrecondition`
  too, in single-App pools as well, so a policy stays valid when an App is
  added. Use it where each App stands for one automation identity and an
  unpinned policy would be signed by a different App from one exchange to the
  next. Off by default. The webhook check does not enforce it.

- In a pool whose Apps are installed on different repositories, pin every
  policy, or set `OCTOSTS_REQUIRE_APP_PIN` to enforce it. A policy read moves
  on to another App when one cannot see the policy repository, but an unpinned
  exchange can still be minted by an App that cannot see the repositories the
  token is for, and then fails.

Notes:

- Deploy new `app`/`webhook` binaries **before** any policy uses `app:` or
  any config uses `app_name:` — older binaries reject unknown fields (the
  webhook fails the check run; the exchange returns an error).
- The webhook PR check validates pin syntax (the `app`/`app_pattern` oneof
  and regexp validity) but has no access to server configuration, so a pin
  naming a nonexistent App passes the check and fails at exchange time.
- Changing or narrowing a pin reassigns sticky mappings that fall outside the
  new set; check runs created by the previously assigned App can no longer be
  updated by the new one. Symmetrically, installing an additional App matched
  by an `app_pattern` can remap `checks: write` callers in deployments without
  a sticky store once the new App becomes visible.
- Upgrading from routing based on App configuration order to canonical ordering
  can remap existing `checks: write` pattern routes once when no sticky store
  is configured. Existing eligible sticky assignments are preserved.
- A pinned App forfeits load balancing: its installation absorbs all of that
  policy's traffic and downstream token usage. That dedicated rate limit is
  usually the point — but budget for it.

### GitHub Enterprise Server (GHES)

OctoSTS can be deployed against a GitHub Enterprise Server instance by setting
the `GITHUB_BASE_URL` environment variable to your GHES API endpoint:

| Variable | Default | Description |
|----------|---------|-------------|
| `GITHUB_BASE_URL` | (empty — uses `https://api.github.com`) | GitHub API base URL for GHES (e.g. `https://github.example.com/api/v3`) |

The URL must use HTTPS. When set, all GitHub API interactions (installation
lookups, trust policy reads, token exchanges, and token revocations) will target
the configured endpoint instead of the public GitHub API.

Note that `GITHUB_BASE_URL` does not affect OIDC discovery, which targets the
issuer named by the presented token. A GHES deployment whose issuer is not
reachable from the public internet should name it in `OCTOSTS_ALLOWED_ISSUERS`,
described below.

### Custom policy directory (`OCTOSTS_POLICY_DIR`)

| Variable | Default | Description |
|----------|---------|-------------|
| `OCTOSTS_POLICY_DIR` | `.github/chainguard` | Directory, relative to the repository root, that holds trust policies and the org trusted-issuer allowlist. |

A self-hosted deployment can read policies from a different directory, for
example:

```sh
OCTOSTS_POLICY_DIR=.github/octo-sts
```

Trust policies are then read from `.github/octo-sts/{name}.sts.yaml` and the
org allowlist from `<ORG_POLICY_REPO>/.github/octo-sts/trusted-token-issuers.yaml`.

The value must be a relative, slash-separated path without a leading or
trailing slash and without `.` or `..` segments. The process refuses to start
otherwise.

Deployments that serve the same organizations, such as staging and production,
should each use their own directory, so each reads, validates and
[cleans up](#policy-cleanup) only its own policies.

> **Note: two-binary config skew.** As with `ORG_POLICY_REPO`, the exchange
> service and the webhook validator each read `OCTOSTS_POLICY_DIR` from their
> own deployment config. Set it on both, or the webhook validates a different
> directory than the exchange reads.

### Trust policy cache (`OCTOSTS_POLICY_CACHE_SIZE`)

| Variable | Default | Description |
|----------|---------|-------------|
| `OCTOSTS_POLICY_CACHE_SIZE` | `200` | Number of trust policies cached in memory per process. |

Each exchange process caches the raw trust-policy YAML it has read, so a
repeat exchange does not mint a contents token, read the file and revoke
the token again. The cache is an LRU with a 5-minute TTL. A deployment
that serves more distinct policies than this evicts entries and pays that
cost on the next exchange for each evicted identity.

```sh
OCTOSTS_POLICY_CACHE_SIZE=500
```

The value must be a positive integer. The process refuses to start
otherwise. The 5-minute TTL, and the 1-hour stale fallback used when
GitHub rate-limits a re-read, are not configurable. The stale fallback
uses the same size. The webhook does not read policies, so the variable
only affects the exchange service; an invalid value still fails startup
of any process that loads the shared configuration.

### Org-level policies only (`OCTOSTS_ORG_POLICY_ONLY`)

| Variable | Default | Description |
|----------|---------|-------------|
| `OCTOSTS_ORG_POLICY_ONLY` | `false` | Refuse exchanges that would read a per-repository trust policy. |

With `OCTOSTS_ORG_POLICY_ONLY=true` on the exchange service, a scope of the
form `org/repo` is rejected with `PermissionDenied` before any policy is read,
unless `repo` is `ORG_POLICY_REPO` (compared exactly, case included). The
scopes `org` and `org/<ORG_POLICY_REPO>` work as before. Use it where every
trust policy must go through the review of the policy repository, so that a
policy file committed to any other repository grants nothing. The webhook
check does not enforce it.

In multi-org routing, set `org_policy_only: true` on a pool to enable the
restriction for that organization. A `false` or omitted value leaves the
global setting in effect; a pool cannot disable a global `true`. The wildcard
pool applies only to organizations without a named pool. Named pools inherit
the global setting, not the wildcard pool's setting. Terraform deployments
can set `org_policy_only_overrides` for configured organization pools.

The exchange accepts scopes in the form `org` or `org/repo`, with an optional
leading `./`. Nested scopes return `InvalidArgument` even when the org-level
policy restriction is disabled.

### Restricting issuers (`OCTOSTS_ALLOWED_ISSUERS`)

| Variable | Default | Description |
|----------|---------|-------------|
| `OCTOSTS_ALLOWED_ISSUERS` | (empty — any issuer) | Comma-separated issuers this deployment will perform OIDC discovery against. |

A token names its own issuer, and octo-sts must fetch that issuer's discovery
document to learn the keys that verify the token. The fetch therefore happens
while the token is still unverified, which means a caller who has presented
nothing but an unsigned assertion chooses a host this deployment connects to.

Setting `OCTOSTS_ALLOWED_ISSUERS` confines that choice to issuers you name:

```sh
OCTOSTS_ALLOWED_ISSUERS=https://token.actions.githubusercontent.com
```

Matching is exact, as it is for the org-level `issuers` list, so a trailing
slash makes a different issuer. Each entry is validated at startup and the
process refuses to start if one could never match a valid issuer.

Entries should be separated by commas without whitespace. Including whitespace
will cause the app to fail to start up with a warning that
OCTOSTS_ALLOWED_ISSUERS contains an entry that is not a valid issuer.

Leave it unset to keep accepting any issuer your trust policies allow. Most
deployments federate a small, fixed set of identity providers and can name them
all; a deployment serving organizations that bring their own issuers, or one
using `issuer_patterns`, will want to leave it unset and rely on the trust
policy and the org-level allowlist instead.

### Restricting OIDC egress (`OCTOSTS_OIDC_BLOCK_PRIVATE_IPS`)

| Variable | Default | Description |
|----------|---------|-------------|
| `OCTOSTS_OIDC_BLOCK_PRIVATE_IPS` | `false` | Also refuse OIDC discovery and key fetches to private (RFC 1918, `fc00::/7`) and shared (`100.64.0.0/10`) addresses. |

Because the caller chooses the issuer, and the issuer's discovery document
chooses the `jwks_uri`, octo-sts checks every address it connects to for OIDC.
These are always refused:

- link-local addresses, including the cloud metadata service at `169.254.169.254`
- other cloud metadata and host-agent addresses (`fd00:ec2::254`,
  `100.100.100.200`, `168.63.129.16`)
- loopback addresses, unless the issuer itself is a local `http://localhost`,
  `http://127.0.0.1` or `http://[::1]` issuer
- unspecified and multicast addresses
- NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses that embed any of
  the above

A `jwks_uri` must also use `https`, unless both it and the issuer are local
`http` addresses.

Private addresses are allowed by default, because a self-hosted deployment may
trust an issuer on one, such as an in-cluster Kubernetes issuer. If none of your
issuers is on a private address, and in particular if your deployment can reach
an internal network, set:

```sh
OCTOSTS_OIDC_BLOCK_PRIVATE_IPS=true
```

When an HTTP proxy is configured (`HTTPS_PROXY`), octo-sts can't see the
address the proxy connects to. It resolves the target name itself and checks
those addresses before handing the request to the proxy. A name that doesn't
resolve from the octo-sts host is refused. The proxy's own address isn't
checked, because you configured it, so a loopback sidecar proxy or one on a
private address keeps working. The proxy resolves the name again,
so a DNS answer that changes in between isn't caught. If you rely on a proxy,
restrict its own egress as well.

### Best Practices

To ensure secure and effective use of octo-sts, follow these recommended practices:

#### Repository Security

- **Enable branch protection**: Configure branch protection rules on your main/default branch to prevent direct commits and require pull request reviews before merging changes. This prevents OctoSTS clients from bypassing security controls by directly merging changes to main without review.

- **Restrict who can approve pull requests**: Limit pull request approval permissions to trusted team members or repository administrators.

- **Restrict trusted token issuers**: Use the [organization-wide allowlist](#organization-trusted-token-issuers) so that only approved identity providers can federate with your repositories. Without it, anyone who can write a trust policy can point `issuer:` at a provider they control.

### Trust Policy Management

- **Principle of least privilege**: Grant only the minimum permissions necessary for your workloads to function. Start with read-only permissions and add write permissions only when required.

- **Scope policies narrowly**: Create specific trust policies for different workloads rather than using broad, catch-all policies.

- **Regular policy reviews**: Periodically review and audit your trust policies (`.github/chainguard/*.sts.yaml`) to ensure they still align with your security requirements. [Policy cleanup](#policy-cleanup) can propose removing the ones nobody uses.

- **Use specific subject matching**: Prefer exact subject matches over broad patterns when possible. For example, use `repo:org@<org-id>/repo@<repo-id>:ref:refs/heads/main` instead of `repo:org@<org-id>/repo@<repo-id>:.*`.

- **Use immutable subject claims**: For GitHub Actions, enable [immutable subject claims](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims) so a policy cannot be satisfied by a different repository or organization that reuses the same name. On an existing repository, update its trust policies to the immutable subject at the same time, since tokens stop matching name-only subjects once the setting is on.

#### Token Management

- **Rotate regularly**: While octo-sts tokens are short-lived, ensure your OIDC token sources (like GitHub Actions) are properly configured and rotated according to best practices.

- **Secure OIDC token handling**: Ensure your workloads properly secure and handle OIDC tokens before exchanging them with octo-sts.

### Policy cleanup

Trust policies outlive the automation they were written for, and removing one
takes a follow-up pull request that is easy to forget. Octo STS can propose
those removals for you. Once a month it opens a pull request in each repository
with unused policies, and an issue for policies that are used but only fail. It
never merges anything.

It is opt-in, per organization.

#### Opting in

Add this policy as `.github/chainguard/octo-sts-cleanup.sts.yaml` in your
organization's `.github` repository:

```yaml
issuer: https://accounts.google.com
# octo-sts-policy-cleanup@octo-sts.iam.gserviceaccount.com, which runs the
# cleanup job for octo-sts.dev.
subject: "101798790782455855833"
claim_pattern:
  email: octo-sts-policy-cleanup@octo-sts\.iam\.gserviceaccount\.com

permissions:
  contents: write # push the branch that removes unused policies
  pull_requests: write # open the pull request from it
  issues: write # report policies that only fail
repositories: [] # every repository the App can access
```

To opt out, delete the policy. If your organization restricts
[trusted token issuers](#organization-trusted-token-issuers), the list must
allow `https://accounts.google.com`.

This grants the cleanup job write access to contents, pull requests and issues
in every repository the App can access. It only uses that access to push one
branch, open pull requests from it, and open or close issues.

#### What it proposes

A policy is proposed for removal when, over the last 90 days:

- no one has tried to exchange a token with it, and
- its file has not changed.

Any exchange attempt counts as use, even a failed one. A policy whose
exchanges have all failed since it last changed is kept, and listed in an
issue titled "Octo STS trust policies that only fail", with the reason for the
latest failure. The issue closes itself once those policies succeed, change, or
are removed.

The job never proposes removing `octo-sts-cleanup` itself, and skips archived
repositories.

#### The pull request

Each repository gets at most one pull request, from the
`octo-sts/octo-sts-cleanup` branch. Each month the job brings it up to date: it
force-pushes the branch when the default branch or the policies to remove have
changed, and closes the pull request once nothing is left to remove.

- **Merging it** removes the listed policies.
- **To keep a policy**, use it or change it. It then drops out of the pull
  request on the next run.
- **Closing the pull request without merging** only postpones it. The next run
  proposes the policies that are still unused again.

#### Running it yourself

A self-hosted deployment can run the same job, `cmd/policy-cleanup`, on a
schedule (`env/octo-sts/policy_cleanup.tf` shows one way). It reads exchange
history from the BigQuery table the cloudevent recorder writes, and exchanges
with your deployment for each organization's `octo-sts-cleanup` policy.

| Variable | Default | Description |
|----------|---------|-------------|
| `STS_DOMAIN` | (required) | The deployment to exchange with, such as `octo-sts.dev`. |
| `GITHUB_APP_SLUGS` | (required) | Every GitHub App the deployment uses, comma-separated. Exchanges rotate across them, so last month's pull request may come from any of them. |
| `EXCHANGE_TABLE` | (required) | The exchange table, as `project.dataset.table`. |
| `OCTOSTS_POLICY_DIR` | `.github/chainguard` | Must match the deployment's. |
| `ORG_POLICY_REPO` | `.github` | Must match the deployment's. |
| `CLEANUP_IDENTITY` | `octo-sts-cleanup` | The opt-in policy's name, and the branch name after `octo-sts/`. |
| `WINDOW` | `2160h` (90 days) | How far back an exchange counts as use. The exchange table must keep at least this much history; the job refuses to decide otherwise. |
| `CONCURRENCY` | `8` | How many organizations are checked at once. Each check is one exchange for that organization, so this only changes how long a run takes. |
| `DRY_RUN` | `true` | Only log what would be proposed. |

The job only sees exchanges recorded by its own deployment. If two deployments
read policies from the same organization, such as a staging and a production
deployment, give each its own [policy directory](#custom-policy-directory-octosts_policy_dir).
Otherwise each sees the other's policies as unused.

### Permission updates

Sometimes we need to add or remove a GitHub Permission in order to add/remove permissions that will be include in the
octo-sts token for the users. Due to the nature of GitHub Apps, OctoSTS must request all permissions it might need to use, even if you don't want to use them for your particular installation or policy.

To avoid disruptions for the users, making them to review and approve the changes in the installed GitHub App we
will apply permissions changes for the `octo-sts app` quarterly at any day during the quarter.

An issue will be created to explain what permissions is being added or removed.

Special cases will be discussed in a GitHub issue in https://github.com/octo-sts/app/issues and we might apply more than
one change during the quarter.

### Octo-STS GitHub Permissions

The following permissions are the currently enabled in octo-Sts and will be available when installing the GitHub APP

#### Repository Permissions

- **Actions**: `Read/Write`
- **Administration** : `Read-only`
- **Attestations**: `No Access`
- **Checks**: `Read/Write`
- **Code Scanning Alerts**: `Read/Write`
- **Codespaces**: `No Access`
- **Codespaces lifecycle admin**: `No Access`
- **Codespaces metadata**: `No Access`
- **Codespaces secrets**: `No Access`
- **Commit statuses**: `Read/Write`
- **Contents**: `Read/Write`
- **Custom properties**: `No Access`
- **Dependabot alerts**: `No Access`
- **Dependabot secrets**: `No Access`
- **Deployments**: `Read/Write`
- **Discussions**: `Read/Write`
- **Environments**: `Read/Write`
- **Issues**: `Read/Write`
- **Merge queues**: `No Access`
- **Metadata (Mandatory)**: `Read-only`
- **Packages**: `Read/Write` (works with the GitHub API, but GHCR rejects App installation tokens for pushes; use `GITHUB_TOKEN` there, see [#840](https://github.com/octo-sts/app/issues/840))
- **Pages**: `Read/Write`
- **Projects**: `Read/Write`
- **Pull requests**: `Read/Write`
- **Repository security advisories**: `No Access`
- **Secret scanning alerts**: `No Access`
- **Secrets**: `No Access`
- **Single file**: `No Access`
- **Variables**: `No Access`
- **Webhooks**: `No Access`
- **Workflows**: `Read/Write`

#### Organization Permissions

- **API Insights**: `Read-only`
- **Administration**: `Read/Write`
- **Blocking users**: `No Access`
- **Custom organizations roles**: `Read and write`
- **Custom properties**: `No Access`
- **Custom repository roles**: `Read and write`
- **Events**: `Read-only`
- **GitHub Copilot Business**: `No Access`
- **Knowledge bases**: `No Access`
- **Members**: `Read/Write`
- **Organization codespaces**: `No Access`
- **Organization codespaces secrets**: `No Access`
- **Organization codespaces settings**: `No Access`
- **Organization dependabot secrets**: `No Access`
- **Personal access token requests**: `No Access`
- **Personal access tokens**: `No Access`
- **Plan**: `No Access`
- **Projects**: `Read/Write`
- **Secrets**: `No Access`
- **Self-hosted runners**: `No Access`
- **Team discussions**: `No Access`
- **Variables**: `No Access`
- **Webhooks**: `No Access`

#### Account Permissions:

- **Block another user**: `No Access`
- **Codespaces user secrets**: `No Access`
- **Copilot Chat**: `No Access`
- **Email addresses**: `No Access`
- **Events**: `No Access`
- **Followers**: `No Access`
- **GPG keys**: `No Access`
- **Gists**: `No Access`
- **Git SSH keys**: `No Access`
- **Interaction limits**: `No Access`
- **Plan**: `No Access`
- **Profile**: `No Access`
- **SSH signing keys**: `No Access`
- **Starring**: `No Access`
- **Watching**: `No Access`

### AWS KMS signing metrics

With `KMS_PROVIDER=aws`, `octosts_kms_sign_throttled_attempts_total` counts each
`Sign` attempt returning `ThrottlingException`, including attempts followed by
a successful retry and final failed attempts. It has no labels, resets on process
restart, and leaves SDK retry behavior unchanged. With `METRICS=true`, scrape
`/metrics` on each replica. A successful token exchange does not rule out KMS
throttling.

### Token exchange metrics

With `METRICS=true`, the existing `/metrics` endpoint also exports gRPC server
metrics for incoming token exchanges. `grpc_server_handled_total` records results
by `grpc_code`, and `grpc_server_handling_seconds` records handler latency.
Filter on `grpc_method="Exchange"` to distinguish exchanges from other RPCs.
Caller-provided client IDs are not included as metric labels. REST exchanges pass
through the same gRPC handler and are counted once. Expected authentication or
policy denials are not infrastructure errors. Requests rejected before reaching
the gRPC handler are not included. With `METRICS=false`, the server metrics
interceptor is not installed.
