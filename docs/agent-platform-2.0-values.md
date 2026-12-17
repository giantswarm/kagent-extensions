# Settings on the 2.0 line

Mount agent-platform's extensions settings in a ConfigMap at
`/etc/kagent-extensions/extensions.yaml`. The kagent chart supplies
`/etc/kagent/controller.yaml` separately. Include the extensions ConfigMap
in the controller rollout checksum so a configuration change restarts the
controller. The table maps the 1.x settings to the two files.

| 1.x key | 2.0 setting | How agent-platform derives it |
|---|---|---|
| `KAGENT_AUTHORIZATION_MODE=kubernetes` | `authorization_mode: kubernetes` | always `kubernetes` |
| `KAGENT_AUTHORIZATION_NAMESPACE_SELECTOR` | `namespace_selector` | the organization label, as a key-exists selector |
| `KAGENT_AUTHORIZATION_INCLUDE_NAMESPACES` | `include_namespace` | the public agents namespace, beside the selected ones |
| `KAGENT_WATCH_NAMESPACES` | `kubernetes.watchNamespaces` in `controller.yaml` | the chart's `watchNamespaces`; when set, collection reads range over it instead of the selector |
| `KAGENT_AUTHORIZATION_SESSION_READER_SERVICE_ACCOUNT` | `session_reader` | klaus-gateway's ServiceAccount while refusal notices are on; empty admits none |
| `KAGENT_AUTHORIZATION_GROUPS_CLAIM` | `oidc_groups_claim` | `groups` |
| `KAGENT_AUTHORIZATION_GROUPS_PREFIX`, `KAGENT_AUTHORIZATION_USERNAME_PREFIX` | `oidc_groups_prefix`, `oidc_username_prefix` | the API server's OIDC prefixes (empty) |
| `KAGENT_AUTHORIZATION_SERVICE_ACCOUNT_TOKEN_AUDIENCE` | `machine_audience` | `kagent` |
| (any ServiceAccount with that audience) | `machine_caller` | workspace-manager while workspaces are on, agent-platform-operator while organizations are on; any other ServiceAccount is refused |
| `KAGENT_AUTH_ISSUER`, `KAGENT_AUTH_AUDIENCES`, `KAGENT_AUTH_JWKS_URL`, `KAGENT_AUTH_JWKS_ALLOW_HTTP` | `oidc_issuers` | a list of issuers with `issuer`, `audiences`, and `jwksURL`; an in-cluster `http://` key set is accepted |
| `KAGENT_AUTH_USER_ID_CLAIM=email` | `oidc_username_claim: email` | `email`; a token whose email is not verified is refused |
| `KAGENT_AUTH_MODE=trusted-proxy` | none | the binary reads the bearer token alone; `server.auth.mode` in `controller.yaml` is not read |
| `KAGENT_SESSION_CREDENTIAL_AUTHORITY` | `egress_credentials` | one Basic and one Bearer entry per `workspace-manager.providers` instance, under muster's authority ([egress credentials](egress-credentials.md)) |
| `IMAGE_TAG` | `chart_release` | the kagent chart release the installation runs |
| `KAGENT_LOG_LEVEL` | `logging.level` in `controller.yaml`, or `log_level` in `extensions.yaml` | |

## Chart configuration example

The example shows the settings for an installation with organizations,
workspaces, refusal notices, and a GitHub provider. The chart supplies the
actual issuer, client IDs, ServiceAccounts, and provider instances.

```yaml
oidc_issuers:
  - issuer: https://dex.example.com
    audiences: [backstage, muster, kagent]
    jwks_url: http://dex.giantswarm.svc.cluster.local:5556/keys
oidc_username_claim: email
oidc_groups_claim: groups
machine_audience: kagent
machine_caller:
  - agent-platform/workspace-manager
  - agent-platform/agent-platform-operator
session_reader: agent-platform/klaus-gateway
authorization_mode: kubernetes
namespace_selector: agent-platform.giantswarm.io/organization
include_namespace: [public-agents]
egress_credentials:
  - origin: https://github.com
    prefix: "Basic "
    uri: ate-secret://muster.giantswarm.io/github/git
  - origin: https://api.github.com
    prefix: "Bearer "
    uri: ate-secret://muster.giantswarm.io/github/api
chart_release: 2.0.0-rc.1
```

Egress credential URIs refer to credentials fetched by Substrate at request
time. Keep database and signing secrets in mounted files named by the
`*_file` fields of `controller.yaml`. A `config` path in `extensions.yaml`
is relative to that file. A CLI `--config` path is relative to the working
directory.

## Controller authentication

- `server.auth.serviceAccount`: upstream's ServiceAccount verifier would answer
  ServiceAccount tokens before this binary and admit any ServiceAccount. The
  binary refuses to start with it set.

## Jobs

The chart's migration job (`--migrate-only`) and the CR conversion
(`--convert-crs`) run the fork's own controller image. This binary refuses
those flags.

## The user ID

Records (Sessions, Checkpoints, memories) are keyed on the person's raw user ID
(the `email` claim), as the 1.x controller stored them, so Sessions converted
from a 1.x database stay with their creator. OIDC names `iss` and `sub` as the
only stable identifier; an email can be reassigned. Moving to `sub` needs a
data migration of every record's owner and is a separate decision.
