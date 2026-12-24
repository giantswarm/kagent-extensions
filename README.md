# kagent-extensions

An out-of-tree build of the kagent controller. The kagent controller's
start-up is a library: `github.com/kagent-dev/kagent/go/core/pkg/app` exposes
`app.Run` and `app.Options`. This binary embeds the controller through
`app.Options` and builds against Giant Swarm's fork,
[giantswarm/kagent-upstream](https://github.com/giantswarm/kagent-upstream),
with its own authenticator and authorizer.

**Status:** builds on the fork's release `FORK_VERSION` names, on kagent
v1.0.3. The kagent 1.x line runs an earlier build of it (`controller-extensions`
1.34.0).

## What it does

`app.Options{Authenticator, Authorizer}` replaces the controller's
trusted-proxy authenticator and its default authorizer. Credentials an Agent's
requests carry are kagent's own: `authentication` of an EgressPolicy
destination, where `credentialProvider` names an external provider.

### Authentication

Every call is identified from its `Authorization: Bearer` token alone. The
binary never reads `X-User-Id`, `X-User-Groups`, `X-Agent-Name` or `user_id`:
it ignores them rather than refusing them, so an edge that sets them changes
nothing.

| Caller | Verified by | User | Groups |
|---|---|---|---|
| End user | Signature, issuer and expiry against one of `oidcIssuers` (discovery and key set, or `jwksUrl`); the token must name one of that issuer's `audiences` | `oidcUsernameClaim` (an `email` must be verified) | `oidcGroupsClaim`, from the verified token only |
| ServiceAccount | A `TokenReview` with `serviceAccountAudience` in `spec.audiences`, cached for `tokenReviewCacheTtl`; an expired token is refused without a review; the ServiceAccount must be one of `allowedServiceAccounts` | `system:serviceaccount:<namespace>:<name>` | as the API server names them |
| Session reader | As a ServiceAccount, for `sessionReader` | as a ServiceAccount | as a ServiceAccount |

Any other token is refused: a token of another issuer and an unsigned token
among them. A Substrate actor JWT is verified by the controller itself
(`runtimeauth`), before this authenticator is asked.

An end user's and a ServiceAccount's records are keyed on their user ID as the token
names it (`Principal.ID`), not encoded with `auth.PrincipalID`, so records a
1.x controller stored stay the caller's. A call to a runtime carries the user
ID in `X-User-Id` and never the caller's bearer token.

ServiceAccount `TokenReview` results are cached with the API server's own token cache
(`k8s.io/apiserver/pkg/authentication/token/cache`). Calls that arrive at the
same time with the same token send one `TokenReview`. Failed reviews are not
cached.

The authenticator also works out which user and groups each call is checked
as, and passes them to the authorizer with the session. The authorizer does
not read them from the principal or from token claims.

### Authorization

Every check is a `SubjectAccessReview`:

- An end user is reviewed as the API server's OIDC authenticator maps the same
  token: the user ID and groups with `oidcUsernamePrefix` and
  `oidcGroupsPrefix`, plus `system:authenticated`. If an end user's user
  name or one of their groups starts with `system:` once prefixed, they are
  still authenticated, but every call that needs a review is refused and every
  collection read comes back empty. Their own records, such as their Sessions,
  still work. The controller stores records under the user ID without the
  prefix.
- A ServiceAccount is reviewed under the names the API server gave it.
- A collection read is scoped per namespace (tenant = namespace): one review
  cluster-wide, then one per namespace of `kubernetes.watchNamespaces`, or of
  the Namespaces `namespaceSelector` selects plus `includeNamespaces`.
- The Namespace roster (`SystemNamespaces`) is a cluster-wide `list` of
  `namespaces`, and the Substrate summary (`SystemSummary`) a cluster-wide
  `list` of `workerpools.ate.dev`: both name every tenant.
- Substrate inventory is reviewed as `list` per namespace on a virtual
  resource in the kagent API group: actors on `substrateactors`, actor
  templates on `substrateactortemplates` and workers on `substrateworkers`
  (all `api.kagent.dev`). Actors and templates are matched by atespace, which
  kagent names after its namespace, and workers by namespace. An end user is
  normally granted none of them.
- A new Session needs `get` on its Agent and `create` on
  `sessions.api.kagent.dev` in the Agent's namespace. Every creator's
  Sessions (`all_creators`) need a cluster-wide `list` on
  `sessions.api.kagent.dev`. To delete a Session that another caller
  created, a caller needs a cluster-wide `delete` on
  `sessions.api.kagent.dev`. Without it, the delete is refused with a message
  that names the verb. A caller's own Sessions need neither. The kagent fork
  release the binary is built on (`FORK_VERSION`) must ask for this review:
  an older release answers NotFound for another caller's Session, whatever
  RBAC grants.
- The session reader may `get` a Session by ID, if RBAC grants it `get` on
  `sessions.api.kagent.dev`, and do nothing else.
- Some records have no Kubernetes object behind them: an existing Session, a
  Checkpoint, a ScheduledRun, a Sandbox and an end user's memories. These are not
  reviewed; their service only returns the caller's own rows and rows shared
  with them. `internal/authz/rules.go` lists how each resource type is checked,
  and a type missing from it is refused.
- Review results are cached for `authorizationDecisionTtl`, up to 32768
  entries, and identical reviews that arrive at the same time are sent once.
  If the API server does not answer, or answers with an `evaluationError`, the
  call fails as `Unavailable` rather than as a refusal, and nothing is cached.

`authorizationMode: noop` permits every call of an authenticated caller.

## Configuration

The binary reads two files: its own settings in
`/etc/kagent-extensions/extensions.yaml`, and the kagent chart's
`/etc/kagent/controller.yaml`. [docs/configuration.md](docs/configuration.md)
lists the settings and flags, and how agent-platform derives them.

The controller's ServiceAccount needs `create` on `tokenreviews` and
`subjectaccessreviews`, and `list` on `namespaces` when it ranges over a
selector.

## The kagent chart's release

The binary is the kagent controller of one fork release, `FORK_VERSION`, and
runs only under the kagent chart of that release: the chart's Deployment,
CRDs and configuration are written for its own controller, and the controller
migrates the database at start. The chart names no release to its controller,
so the installation sets `chartRelease`. At start the binary compares it
with `FORK_VERSION` and requires a match. Set `allowVersionSkew: true` to
test a different release.

## Seams it relies on

| Seam | Where | Fork ledger row | |
|---|---|---|---|
| `app.Run(ctx, cfg, opts)`, `app.Options{Authenticator, Authorizer}`, `auth.AuthProvider`, `auth.CollectionAuthorizer`, `auth.ControlPlaneSession`, `config.Load` | upstream | | |
| `auth.SessionReaderSession` | fork only | `auth-admit-one-serviceaccount-to-read-any` | the session reader, and the tombstone read of a deleted Session; the controller refuses it on every route but `GetSession` |
| `auth.ErrReviewUnavailable`, mapped to `Unavailable` by the controller's services | fork only | `auth-authorize-each-caller-against-kubernetes-rbac` | without it an unanswered review is a refusal; upstream maps every authorizer error to `PermissionDenied` |
| `app.Options.ExtraMigrations`, `migrations.LineSources` | `ExtraMigrations` upstream, `LineSources` fork only | `api-add-reusable-egress-policies-for-agents` | the line's own migrations, which the fork's controller runs after the built-in ones; `TestOptionsFollowTheForkController` fails when the fork's controller sets an option this binary does not |
| The Session service's `get` on the Agent before a new Session | fork only | `auth-authorize-each-caller-against-kubernetes-rbac` | upstream's form is kagent-dev/kagent#3299 |

A re-pin that drops one of these rows breaks the build of this binary.

## End-to-end test

`e2e/` proves the binary against a running kagent installation. It swaps the
controller Deployment's image for the binary's, mounts the extensions
configuration, and calls the controller's API port
directly, through a port-forward of its own:

- identity headers alone are refused, and change nothing beside a token;
- an end user's token is verified against a test issuer and one of its
  audiences, and RBAC on the end user and the token's groups decides the
  Harness roster and whether a Session starts;
- a ServiceAccount is admitted only with a token for the controller's audience
  and only from the allowlist;
- the session reader may get a Session and nothing else;
- a Session another caller created is deleted only by a caller RBAC grants a
  cluster-wide `delete` on `sessions.api.kagent.dev`: a ServiceAccount
  granted the cluster-wide `list` alone, and another end user, are refused, and
  an end user deletes their own with no grant.

It creates its RBAC, ServiceAccounts, a namespace and a pod that serves the test
issuer's keys, and removes them and restores the controller afterwards. The
image must be pullable by the cluster. Suspend anything that reverts drift on
the controller Deployment (a Flux HelmRelease with drift detection) for the run.

```sh
KAGENT_E2E_IMAGE=gsoci.azurecr.io/giantswarm/kagent/controller-extensions:<release> \
  go test ./e2e/ -v -count=1 -timeout 20m
```

The fork's `controller-extensions` image is the runtime the installations run
and the `E2E` workflow tests. This repository's own image
(`gsoci.azurecr.io/giantswarm/kagent-extensions`, from its `Dockerfile`) is
another runtime (`scratch`, user 1000), and no workflow runs the suite on it.

`KAGENT_E2E_NAMESPACE` names the controller's namespace (default `kagent`),
`KAGENT_E2E_ISSUER_IMAGE` an image with busybox's `httpd` (default
`gsoci.azurecr.io/giantswarm/busybox:1.37.0`), `KAGENT_E2E_AGENT` a ready
Agent, `<namespace>/<name>`, that the test starts Sessions on; the delete cases
skip without it. Without `KAGENT_E2E_IMAGE` the suite skips.
The binary stops under a kagent chart of another release than the one it is
built on (see "The kagent chart's release"); run the suite against an
installation of the same release.

The `E2E` GitHub Actions workflow runs the suite on every pull request and on
`main` once the fork has tagged the release `FORK_VERSION` names (its first
job looks the tag up and skips the suite with a notice otherwise), in a Kind
cluster that runs the published release of the kagent fork
that `FORK_VERSION` names: its chart, its Substrate and an Agent of its own.
The workflow reads the release from `FORK_VERSION` and has no pin of its own.
It checks that the release's tag is the commit `FORK_VERSION` names and that
`go.mod` has the same `replace` lines as the release. The image under test is
built with the release's `go/extensions.Dockerfile`, the file that builds the
fork's published `controller-extensions` image, with the commit of this
checkout as its source, and loaded into the Kind cluster. It has the runtime
the installations run (the base image, user 65532 and `HOME`) and the code of
this checkout. A change under `internal/` is therefore tested on its own pull
request, and a change of the fork's runtime that breaks the controller fails
the workflow once `FORK_VERSION` names that release.

## Pinning the fork

`go.mod` pins the fork with `replace` lines. At each re-pin:

1. **Use the pseudo-version of the fork's release tag commit, and name the
   release in `FORK_VERSION`** (`<release> <first 12 characters of the
   commit>`; `TestForkVersionMatchesGoMod` holds the two together). The fork keeps
   upstream's module path (`github.com/kagent-dev/kagent/go`) and has no
   `go/vX` tags, so the pin is a pseudo-version such as
   `v0.0.0-20261022160333-e5785cca562a` (release `v1.24.6`): `v0.0.0-`, the
   commit time in UTC as `yyyymmddhhmmss`, and the first 12 characters of the
   commit hash.
2. **Copy the fork's own `replace` block.** A dependency's `replace` lines do
   not apply to the main module, so every `replace` in the fork's `go/go.mod`
   must be copied into this `go.mod`, and kept equal to it.
3. **Make `main.go` follow the seam.** `app.Run` and `app.Options` change
   between fork versions. `main.go` loads the configuration as the fork's
   `core/cmd/controller/main.go` does; `TestOptionsFollowTheForkController`
   fails when that file sets an `app.Options` field this binary does not.
4. **Keep the dependencies the fork builds with.** A module the fork already
   requires (`github.com/coreos/go-oidc/v3`, `k8s.io/apiserver`, for example)
   stays at the fork's version.
5. **The e2e release follows.** The `E2E` workflow reads its release from
   `FORK_VERSION`. That release must ask the authorizer about a delete of
   another creator's Session (`1.31.1-rc.3` and later), or the delete cases
   of the suite fail.
6. **Follow the fork's resource types.** `TestRulesFollowTheFork` reads the
   resource types the fork's services pass to the authorizer at the pinned
   commit (every `auth.Resource{Type: ...}` literal and `kubecrud.NewService`
   type under `core/`) and compares them with `internal/authz/rules.go`. If
   the fork added or removed a type, the test fails: add or drop the rule.
7. **Name the release the line's way.** The fork's own `v1.0.Z` tags belong
   to its 1.0 maintenance line and are not upstream's `v1.0.Z`; a candidate
   of the 2.0 line is `2.0.0-rc.N` in `FORK_VERSION`.

Then run `go mod tidy`, `go build ./...` and `go test ./...`.
`renovate-custom.json5` keeps Renovate off the fork pin, the fork's `replace`
lines (`go.ate.dev/substrate => github.com/giantswarm/substrate`) and the modules the fork requires
that this binary uses directly (`github.com/coreos/go-oidc/v3`, `k8s.io/*`):
a digest of the fork's branch carries migrations no release has,
which the binary would apply to an installation's database.

## Build

```sh
go build ./...
go test ./...
```

The image is assembled from a binary that CircleCI builds. To build it locally:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o kagent-extensions-linux-amd64 .
docker buildx build --platform linux/amd64 -t kagent-extensions .
```
