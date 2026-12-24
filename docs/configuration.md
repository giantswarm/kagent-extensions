# Configuration

The binary reads its settings from `/etc/kagent-extensions/extensions.yaml`,
with the kagent controller's strict YAML loader: an unknown field is refused.
Keys are the protobuf JSON names (lowerCamelCase), as in the kagent chart's
`controller.yaml`; the proto field names (`snake_case`) are accepted too. The
schema is `proto/kagent/extensions/config/v1/extensions.proto`.

## Settings

| Field | Default | Description |
|---|---|---|
| `oidcIssuers` | required | the issuers of end users' tokens |
| `oidcIssuers[].issuer` | required | the issuer identifier, the token's `iss` |
| `oidcIssuers[].audiences` | required | the client IDs a token must name one of in `aud` (RFC 9068 section 4) |
| `oidcIssuers[].jwksUrl` | the `jwks_uri` of the issuer's discovery document | where the issuer's keys are read; an in-cluster `http://` URL is accepted |
| `oidcUsernameClaim` | `email` | as the API server's `--oidc-username-claim`; a token whose `email` is not verified is refused |
| `oidcGroupsClaim` | `groups` | as `--oidc-groups-claim`; empty gives end users no groups |
| `oidcUsernamePrefix`, `oidcGroupsPrefix` | empty | as `--oidc-username-prefix` and `--oidc-groups-prefix` |
| `serviceAccountAudience` | `kagent` | the audience a ServiceAccount token must be bound to |
| `allowedServiceAccounts` | none | the ServiceAccounts admitted as callers, `<namespace>/<name>`; any other is refused |
| `sessionReader` | none | the ServiceAccount `<namespace>/<name>` that may get any Session, not also an allowed ServiceAccount |
| `tokenReviewCacheTtl` | `10s` | how long an authenticated ServiceAccount token is remembered |
| `authorizationMode` | `kubernetes` | `kubernetes` reviews calls against RBAC, `noop` permits every authenticated caller |
| `namespaceSelector`, `includeNamespaces` | empty | the namespaces a collection read ranges over while `watchNamespaces` is empty |
| `authorizationDecisionTtl` | `10s` | how long a SubjectAccessReview answer is reused |
| `chartRelease` | required unless skew is allowed | the kagent chart release the controller runs under |
| `allowVersionSkew` | `false` | run under a kagent chart of another release |

## Flags

| Flag | Default | Description |
|---|---|---|
| `--extensions-config` | `/etc/kagent-extensions/extensions.yaml` | this binary's settings |
| `--config` | `/etc/kagent/controller.yaml` | the kagent chart's controller configuration |
| `--log-level` | `logging.level` of the controller configuration | |
| `--check-config` | `false` | validate the configuration and the files it names, then exit |
| `--allow-version-skew` | `allowVersionSkew` | overrides the setting |

## On agent-platform

Mount agent-platform's extensions settings in a ConfigMap at
`/etc/kagent-extensions/extensions.yaml`. The kagent chart supplies
`/etc/kagent/controller.yaml` separately. Include the extensions ConfigMap
in the controller rollout checksum so a configuration change restarts the
controller. The table maps the 1.x settings to the two files.

| 1.x key | 2.0 setting | How agent-platform derives it |
|---|---|---|
| `KAGENT_AUTHORIZATION_MODE=kubernetes` | `authorizationMode: kubernetes` | always `kubernetes` |
| `KAGENT_AUTHORIZATION_NAMESPACE_SELECTOR` | `namespaceSelector` | the organization label, as a key-exists selector |
| `KAGENT_AUTHORIZATION_INCLUDE_NAMESPACES` | `includeNamespaces` | the public agents namespace, beside the selected ones |
| `KAGENT_WATCH_NAMESPACES` | `kubernetes.watchNamespaces` in `controller.yaml` | the chart's `watchNamespaces`; when set, collection reads range over it instead of the selector |
| `KAGENT_AUTHORIZATION_SESSION_READER_SERVICE_ACCOUNT` | `sessionReader` | klaus-gateway's ServiceAccount while refusal notices are on; empty admits none |
| `KAGENT_AUTHORIZATION_GROUPS_CLAIM` | `oidcGroupsClaim` | `groups` |
| `KAGENT_AUTHORIZATION_GROUPS_PREFIX`, `KAGENT_AUTHORIZATION_USERNAME_PREFIX` | `oidcGroupsPrefix`, `oidcUsernamePrefix` | the API server's OIDC prefixes (empty) |
| `KAGENT_AUTHORIZATION_SERVICE_ACCOUNT_TOKEN_AUDIENCE` | `serviceAccountAudience` | `kagent` |
| (any ServiceAccount with that audience) | `allowedServiceAccounts` | workspace-manager while workspaces are on, agent-platform-operator while organizations are on; any other ServiceAccount is refused |
| `KAGENT_AUTH_ISSUER`, `KAGENT_AUTH_AUDIENCES`, `KAGENT_AUTH_JWKS_URL`, `KAGENT_AUTH_JWKS_ALLOW_HTTP` | `oidcIssuers` | a list of issuers with `issuer`, `audiences`, and `jwksUrl`; an in-cluster `http://` key set is accepted |
| `KAGENT_AUTH_USER_ID_CLAIM=email` | `oidcUsernameClaim: email` | `email`; a token whose email is not verified is refused |
| `KAGENT_AUTH_MODE=trusted-proxy` | none | the binary reads the bearer token alone; `server.auth.mode` in `controller.yaml` is not read |
| `KAGENT_SESSION_CREDENTIAL_AUTHORITY` | none | an EgressPolicy names the credential provider (`authentication.credentialProvider`) |
| `IMAGE_TAG` | `chartRelease` | the kagent chart release the installation runs |
| `KAGENT_LOG_LEVEL` | `logging.level` in `controller.yaml` | |

## Chart configuration example

The example shows the settings for an installation with organizations,
workspaces and refusal notices. The chart supplies the actual issuer, client
IDs and ServiceAccounts.

```yaml
oidcIssuers:
  - issuer: https://dex.example.com
    audiences: [backstage, muster, kagent]
    jwksUrl: http://dex.giantswarm.svc.cluster.local:5556/keys
oidcUsernameClaim: email
oidcGroupsClaim: groups
serviceAccountAudience: kagent
allowedServiceAccounts:
  - agent-platform/workspace-manager
  - agent-platform/agent-platform-operator
sessionReader: agent-platform/klaus-gateway
authorizationMode: kubernetes
namespaceSelector: agent-platform.giantswarm.io/organization
includeNamespaces: [public-agents]
chartRelease: 2.0.0-rc.2
```

Keep database and signing secrets in mounted files named by the `*File` fields
of `controller.yaml`.

## Controller authentication

- `server.auth.serviceAccount`: upstream's ServiceAccount verifier would answer
  ServiceAccount tokens before this binary and admit any ServiceAccount. The
  binary refuses to start with it set.

## Jobs

The chart's migration job (`--migrate-only`) and the CR conversion
(`--convert-crs`) run the fork's own controller image. This binary refuses
those flags.

## The user ID

Records (Sessions, Checkpoints, memories) are keyed on the end user's raw user ID
(the `email` claim), as the 1.x controller stored them, so Sessions converted
from a 1.x database stay with their creator. OIDC names `iss` and `sub` as the
only stable identifier; an email can be reassigned, and two issuers that
assert the same email name the same end user here. List only issuers that may
speak for each other's users. Moving to `sub` needs a data migration of every
record's owner and is a separate decision.
