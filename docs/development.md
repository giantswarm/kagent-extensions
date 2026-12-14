# Developing on kagent-extensions

## Layout

- `main.go`, `config.go`: flags (and their `KAGENT_EXTENSIONS_*` environment
  variables), the kagent configuration file, and the wiring of the
  authenticator, the authorizer and the egress compiler into `app.Options`.
- `internal/authn`: identifies the caller from its bearer token, and decides
  the subject the call is reviewed as.
- `internal/authz`: answers the controller's checks and collection reads with
  SubjectAccessReviews. `rules.go` says how each resource type is reviewed.
- `internal/egress`: the egress policy compiler that adds credentials to the
  origins an actor's policy grants ([egress credentials](egress-credentials.md)).
- `e2e/`: runs the binary as an installation's controller (see the README).

`GLOSSARY.md` explains the terms used in the code and docs.

## Tests

```sh
go test -race ./...
```

Tests that depend on time use `testing/synctest`, which runs them on a fake
clock. A synctest test cannot talk to an `httptest` server, so the machine
tests configure an issuer they never contact.

`TestRulesFollowTheFork` and `TestOptionsFollowTheForkController` run
`go list -m` to find the pinned fork in the module cache, then read its
source: the resource types its services authorize, and the `app.Options` its
controller sets.

## Lint

```sh
golangci-lint run ./...
```

Build golangci-lint with a Go at least as new as the `go` line in `go.mod`
(1.27.3). A binary built with an older Go refuses to load the configuration:

```sh
GOTOOLCHAIN=go1.27.3 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
```
