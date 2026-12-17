# Egress credentials: git, gh and ChatGPT as the person

A workspace Session runs `git` and `gh` against a forge, and a codex Agent
calls ChatGPT, as the person who started it. The sandbox holds only placeholders (a git credential helper and a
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

Set `egress_credentials` to a list in `extensions.yaml`. The
`--egress-credentials` flag takes a JSON list and replaces the file list.
The field names are kagent's `egress.Credential`. `pathPrefix` exists on this
line only: kagent v1.0.1 has no path scope, and the fork carries it
(`feat(egress): compile path-scoped credential replacements`) on Substrate's
`HttpRuleEffects.path_header_replacements`, whose upstream exit is
agent-substrate/substrate#2541.

| Field | | |
|---|---|---|
| `origin` | required | an exact HTTPS origin with a DNS host: `https://api.github.com`, port 443 unless given |
| `path_prefix` | optional | limits the header to request paths under it, such as `/api/`; for each header the gateway applies the longest matching prefix before the origin-wide header |
| `header` | `Authorization` | compared case-insensitively |
| `prefix` | empty | put before the fetched value verbatim, such as `"Bearer "` |
| `uri` | required | `ate-secret://<provider>/<path>`, the credential the gateway fetches |

The binary refuses an entry that kagent would refuse after the compiler ran,
and a URI of the Kubernetes Secret provider (`k8s.io`), a URI with user
information, a query or a fragment, an HTTP or wildcard origin, and two entries
for the same header on the same origin and path prefix. An empty list leaves the compiler unregistered.

Render the list from
`workspace-manager.providers`, the same provider instances it lists in muster's `credentialProvider.releasable`. muster
answers `ate-secret://<authority>/<instance>/git` with the git credential
already encoded for Basic, and `.../api` with the bare token:

```yaml
egress_credentials:
  - origin: https://github.com
    prefix: "Basic "
    uri: ate-secret://muster.giantswarm.io/github/git
  - origin: https://api.github.com
    prefix: "Bearer "
    uri: ate-secret://muster.giantswarm.io/github/api
  - origin: https://gitlab.example.com
    prefix: "Basic "
    uri: ate-secret://muster.giantswarm.io/gitlab/git
  - origin: https://gitlab.example.com
    path_prefix: /api/
    prefix: "Bearer "
    uri: ate-secret://muster.giantswarm.io/gitlab/api
  - origin: https://chatgpt.com
    path_prefix: /backend-api/codex/
    prefix: "Bearer "
    uri: ate-secret://muster.giantswarm.io/chatgpt/api
```

The path scopes have two users. GitLab serves git (Basic) and its API (Bearer)
on one origin. ChatGPT's account-wide login must reach only the Codex backend
(`/backend-api/codex/`) and not the rest of chatgpt.com. A codex ChatGPT
ModelConfig sets `actorJwt`, so kagent compiles an origin-wide Actor JWT header
for chatgpt.com, and the person's login is added under the path prefix, which
takes precedence there.

A `tokenPassthrough` target (RemoteMCPServer, ModelConfig, ModelProviderConfig)
must end with an origin-wide header once any compiler is registered, or kagent
refuses the actor's policy. An entry without `pathPrefix` for the target's
origin and header binds it to the URI; a path-scoped entry does not. This
controller forwards no caller token, so a target no entry binds has nothing to
pass through.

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
whether or not the Session was started with forge access.

What stays per person is the token: muster answers only for an Actor that
agent-manager bound as a person, only with that person's grant, and only for a
provider in the binding and on the releasable list. An unbound Session gets
muster's refusal, never another person's token.

## Standards

| Standard | Where |
|---|---|
| RFC 6750 (Bearer) | forge API calls: `Authorization: Bearer <token>` |
| RFC 7617 (Basic) | git over HTTPS, with the token as password, as the forges document it |
| OAuth 2.1 | muster is the OAuth client: the access and refresh tokens stay in muster, and the sandbox never holds them |
| RFC 9700 §2.3 (audience-restricted access tokens) | the caller's token is issued for the controller; `UpstreamAuth` does not forward it to a runtime, which gets the user ID in kagent's `X-User-Id` header instead. Each forge or ChatGPT token goes only to the origins (and path) the installation pins it to |
| none (credential injection) | the egress gateway, a platform component, puts the token muster holds as the OAuth client on the request; the sandbox only holds placeholders. No OAuth or MCP specification defines this hop, and forges offer no token exchange (RFC 8693) to replace it |

## Upstream

The compiler uses kagent's extension point for embedding controllers
(`app.Options.EgressPolicyCompilers`, kagent-dev/kagent#3263) as designed, so
it is no fork deviation and needs no upstream exit. An `EgressAuthentication`
source naming a credential URI would not replace it: EgressPolicy is a
namespaced object an organization admin writes, and such a source would let
them put a person's forge token on any origin. Which token goes to which origin
stays an installation setting.

Two upstream changes would narrow it:

1. agent-substrate/substrate#2541, the path scope, after which `pathPrefix`
   needs a kagent upstream change on `egress.Credential` too;
2. kagent-dev/kagent#3441, the Session in the compiler input, so the header is
   added only to Sessions started with the provider rather than to every
   Session in the namespace.
