# Settings on the 2.0 line

On the 1.x line the kagent chart rendered the controller's settings as
environment variables (`KAGENT_AUTHORIZATION_*`, `KAGENT_AUTH_*`,
`KAGENT_SESSION_CREDENTIAL_AUTHORITY`, `IMAGE_TAG`). On the 2.0 line the chart
renders one configuration file, `/etc/kagent/controller.yaml`, which carries
no authorization settings. This binary keeps its own flags and their
`KAGENT_EXTENSIONS_*` variables, which agent-platform sets in
`kagent.controller.env` as it does on 1.x
(`agent-platform.kagent.extensions`). The table maps each 1.x key to what the
2.0 Deployment sets.

| 1.x key | 2.0 setting | How agent-platform derives it |
|---|---|---|
| `KAGENT_AUTHORIZATION_MODE=kubernetes` | `KAGENT_EXTENSIONS_AUTHORIZATION_MODE=kubernetes` | always `kubernetes` |
| `KAGENT_AUTHORIZATION_NAMESPACE_SELECTOR` | `KAGENT_EXTENSIONS_NAMESPACE_SELECTOR` | the organization label, as a key-exists selector |
| `KAGENT_AUTHORIZATION_INCLUDE_NAMESPACES` | `KAGENT_EXTENSIONS_INCLUDE_NAMESPACE` | the public agents namespace, beside the selected ones |
| `KAGENT_WATCH_NAMESPACES` | `kubernetes.watchNamespaces` in `controller.yaml` | the chart's `watchNamespaces`; when set, collection reads range over it instead of the selector |
| `KAGENT_AUTHORIZATION_SESSION_READER_SERVICE_ACCOUNT` | `KAGENT_EXTENSIONS_SESSION_READER` | klaus-gateway's ServiceAccount while refusal notices are on; empty admits none |
| `KAGENT_AUTHORIZATION_GROUPS_CLAIM` | `KAGENT_EXTENSIONS_OIDC_GROUPS_CLAIM` | `groups` |
| `KAGENT_AUTHORIZATION_GROUPS_PREFIX`, `KAGENT_AUTHORIZATION_USERNAME_PREFIX` | `KAGENT_EXTENSIONS_OIDC_GROUPS_PREFIX`, `KAGENT_EXTENSIONS_OIDC_USERNAME_PREFIX` | the API server's OIDC prefixes (empty) |
| `KAGENT_AUTHORIZATION_SERVICE_ACCOUNT_TOKEN_AUDIENCE` | `KAGENT_EXTENSIONS_MACHINE_AUDIENCE` | `kagent` |
| (any ServiceAccount with that audience) | `KAGENT_EXTENSIONS_MACHINE_CALLER` | workspace-manager while workspaces are on, agent-platform-operator while organizations are on; any other ServiceAccount is refused |
| `KAGENT_AUTH_ISSUER`, `KAGENT_AUTH_AUDIENCES`, `KAGENT_AUTH_JWKS_URL`, `KAGENT_AUTH_JWKS_ALLOW_HTTP` | `KAGENT_EXTENSIONS_OIDC_ISSUERS` | `[{"issuer", "audiences", "jwksURL"}]`; an in-cluster `http://` key set is accepted |
| `KAGENT_AUTH_USER_ID_CLAIM=email` | `KAGENT_EXTENSIONS_OIDC_USERNAME_CLAIM=email` | `email`; a token whose email is not verified is refused |
| `KAGENT_AUTH_MODE=trusted-proxy` | none | the binary reads the bearer token alone; `server.auth.mode` in `controller.yaml` is not read |
| `KAGENT_SESSION_CREDENTIAL_AUTHORITY` | `KAGENT_EXTENSIONS_EGRESS_CREDENTIALS` | not rendered yet; to be one Basic and one Bearer entry per `workspace-manager.providers` instance, under muster's authority ([egress credentials](egress-credentials.md)) |
| `IMAGE_TAG` | `KAGENT_EXTENSIONS_CHART_RELEASE` | not rendered yet; to be the kagent chart release the installation runs |
| `KAGENT_LOG_LEVEL` | `logging.level` in `controller.yaml`, or `KAGENT_EXTENSIONS_LOG_LEVEL` | |

## What `controller.yaml` must not set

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
