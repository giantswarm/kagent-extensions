# Git and gh as the person

A workspace Session runs `git` and `gh` against a forge as the person who
started it. The sandbox holds only placeholders (a git credential helper and a
`GH_TOKEN` that are not real tokens). The egress gateway replaces the
`Authorization` header of each request to the forge with the person's token,
which it fetches from muster's credential provider. The token never enters the
sandbox or the controller.

## Who does what

| Question | Answered by | Mechanism |
|---|---|---|
| May this Agent reach the forge at all? | kagent, upstream | an `EgressPolicy` granting the forge origins, selected through `Agent.spec.egressPolicyRefs` |
| Which credential goes on a granted forge origin? | this binary | `--egress-credentials`, an `egresspolicy.Compiler` (`app.Options.EgressPolicyCompilers`) |
| Whose token is it? | muster | the Session binding agent-manager made as the person (`PUT /session-bindings`) for the Session's Actor |

The compiler never grants an origin. For each entry of `--egress-credentials`
it looks for the HTTPS rule that grants exactly that origin in the actor's
policy, and adds a `CredentialHeader{header, prefix, credential_uri}` to it.
An Agent that selects no EgressPolicy granting the forge reaches no forge and
gets no credential. A header the Agent's own EgressPolicy already binds
(`secretKeyRef` or `actorJwt`) on the same origin and path prefix is kept, and
this binary's entry is skipped.

## Configuration

`--egress-credentials` (`KAGENT_EXTENSIONS_EGRESS_CREDENTIALS`) is a JSON list.
The field names are upstream's (`egress.Credential`, `EgressAuthentication`):

| Field | | |
|---|---|---|
| `origin` | required | an exact HTTPS origin with a DNS host: `https://api.github.com`, port 443 unless given |
| `pathPrefix` | optional | limits the header to request paths under it, such as `/api/` |
| `header` | `Authorization` | compared case-insensitively |
| `prefix` | empty | put before the fetched value verbatim, such as `"Bearer "` |
| `uri` | required | `ate-secret://<provider>/<path>`, the credential the gateway fetches |

The binary refuses an entry that kagent would refuse after the compiler ran,
and a URI of the Kubernetes Secret provider (`k8s.io`), a URI with user
information, a query or a fragment, an HTTP or wildcard origin, and two entries
for the same header on the same origin and path prefix. Without the flag, no
compiler is registered.

agent-platform does not render the list yet. It is to derive it from
`workspace-manager.providers`, the same provider instances it lists in muster's `credentialProvider.releasable`. muster
answers `ate-secret://<authority>/<instance>/git` with the git credential
already encoded for Basic, and `.../api` with the bare token:

```json
[
  {"origin": "https://github.com", "prefix": "Basic ", "uri": "ate-secret://muster.giantswarm.io/github/git"},
  {"origin": "https://api.github.com", "prefix": "Bearer ", "uri": "ate-secret://muster.giantswarm.io/github/api"},
  {"origin": "https://gitlab.example.com", "prefix": "Basic ", "uri": "ate-secret://muster.giantswarm.io/gitlab/git"},
  {"origin": "https://gitlab.example.com", "pathPrefix": "/api/", "prefix": "Bearer ", "uri": "ate-secret://muster.giantswarm.io/gitlab/api"}
]
```

The installation also needs, outside this binary:

- an `EgressPolicy` granting the forge origins, with no `authentication`, in
  each namespace whose Agents use git, and `egressPolicyRefs` naming it on
  those Agents;
- the Harness placeholder environment (credential helper, `GH_TOKEN`);
- muster's credential provider, with the provider instances releasable, and
  agent-manager binding each Session's Actor as the person.

## Scope

The compiler input (`egresspolicy.Input`) carries the atespace, which is the
Agent's namespace, and not the Session. So the header rule applies to every
Session of every Agent in that namespace that selects the forge EgressPolicy,
whether or not the Session was started with forge access. On the 1.x line the
rule was compiled per Session from its admission grant.

What stays per person is the token: muster answers only for an Actor that
agent-manager bound as a person, only with that person's grant, and only for a
provider in the binding and on the releasable list. An unbound Session gets
muster's refusal, never another person's token.

## Standards

| Standard | Where |
|---|---|
| RFC 6750 (Bearer) | forge API calls: `Authorization: Bearer <token>` |
| RFC 7617 (Basic) | git over HTTPS, with the token as password, as the forges document it |
| OAuth 2.1 | the forge access token and its refresh token stay in muster; the client (the sandbox) never holds them |
| RFC 9700 §2.3 (audience-restricted access tokens) | the caller's token is issued for the controller; `UpstreamAuth` does not forward it to a runtime, which gets the user ID in kagent's `X-User-Id` header instead |
| MCP authorization, Access Token Privilege Restriction (no token passthrough) | the forge token is issued to muster for the forge, and only the egress gateway puts it on a request; no MCP server or runtime receives the caller's token. kagent's own `tokenPassthrough` (RemoteMCPServer, ModelConfig, ModelProviderConfig) gets no token from this controller |

## Upstream exit

The compiler is the bridge for one gap: an `EgressAuthentication` source can be
`secretKeyRef` or `actorJwt`, not a credential URI of another provider.
kagent already validates any `ate-secret://` provider in a compiled policy. Two
upstream changes remove this binary's part:

1. an `EgressAuthentication` source that names a credential URI, limited to
   the providers the installation's controller configuration allows (no
   upstream issue is filed yet; kagent-dev/kagent#3096 covers Kubernetes
   Secrets only); the forge
   EgressPolicy then carries the credential itself and `--egress-credentials`
   goes away;
2. kagent-dev/kagent#3441, the Session in the compiler input, for a rule per
   Session.
