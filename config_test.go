package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kagent-dev/kagent/go/core/pkg/auth"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/giantswarm/kagent-extensions/internal/authn"
	"github.com/giantswarm/kagent-extensions/internal/authz"
	"github.com/giantswarm/kagent-extensions/internal/egress"
)

const unknownFieldError = "unknown field"

// publicAgentsNamespace is the namespace of public agents the platform includes.
const publicAgentsNamespace = "public-agents"

const issuerConfig = `oidc_issuers:
  - issuer: https://dex.example.com
    audiences: [oauth2-proxy, backstage, muster, kagent-cli]
    jwksURL: http://dex.dex.svc:5557/keys
chart_release: 2.0.0-rc.1
`

func parse(t *testing.T, yaml string, arguments ...string) (options, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "extensions.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
	flags := flag.NewFlagSet("kagent-extensions", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return parseOptions(flags, append([]string{"--extensions-config", path}, arguments...))
}

func TestExtensionsConfig(t *testing.T) {
	o, err := parse(t, issuerConfig+`
oidc_username_prefix: 'oidc:'
oidc_groups_prefix: 'oidc:'
machine_callers: [agent-platform/workspace-manager, agent-platform/agent-manager]
session_reader: agent-platform/klaus-gateway
namespace_selector: agent-platform.giantswarm.io/organization
include_namespaces: [public-agents]
token_review_cache_ttl: 5s
egress_credentials:
  - origin: https://api.github.com
    prefix: 'Bearer '
    uri: ate-secret://muster.giantswarm.io/github/api
`)
	require.NoError(t, err)
	require.Equal(t, defaultControllerConfig, o.GetConfig())
	require.False(t, o.GetCheckConfig())
	require.Equal(t, authorizationModeKubernetes, o.GetAuthorizationMode())
	authenticator, err := o.authenticatorConfig()
	require.NoError(t, err)
	require.Equal(t, []authn.Issuer{{URL: "https://dex.example.com", Audiences: []string{"oauth2-proxy", "backstage", "muster", "kagent-cli"}, JWKSURL: "http://dex.dex.svc:5557/keys"}}, authenticator.Issuers)
	require.Equal(t, "email", authenticator.UsernameClaim)
	require.Equal(t, "groups", authenticator.GroupsClaim)
	require.Equal(t, "oidc:", authenticator.UsernamePrefix)
	require.Equal(t, "oidc:", authenticator.GroupsPrefix)
	require.Equal(t, "kagent", authenticator.MachineAudience)
	require.Equal(t, []string{"system:serviceaccount:agent-platform:workspace-manager", "system:serviceaccount:agent-platform:agent-manager"}, authenticator.MachineCallers)
	require.Equal(t, "system:serviceaccount:agent-platform:klaus-gateway", authenticator.SessionReader)
	require.Equal(t, 5*time.Second, authenticator.ReviewCacheTTL)

	authorizer, err := o.authorizerConfig([]string{"org-west"})
	require.NoError(t, err)
	require.True(t, authorizer.NamespaceSelector.Matches(labels.Set{"agent-platform.giantswarm.io/organization": "west"}))
	require.False(t, authorizer.NamespaceSelector.Matches(labels.Set{"kubernetes.io/metadata.name": "kube-system"}))
	require.Equal(t, []string{publicAgentsNamespace}, authorizer.IncludedNamespaces)
	require.Equal(t, []string{"org-west"}, authorizer.Namespaces)
	require.Equal(t, authz.DefaultDecisionTTL, authorizer.DecisionTTL)

	compilers, err := o.egressPolicyCompilers()
	require.NoError(t, err)
	require.Len(t, compilers, 1)
	require.IsType(t, &egress.CredentialCompiler{}, compilers[0])
}

// The documented form uses the protobuf JSON names, as the kagent chart's
// controller.yaml does.
func TestExtensionsConfigJSONNames(t *testing.T) {
	o, err := parse(t, `
oidcIssuers:
  - issuer: https://dex.example.com
    audiences: [kagent]
    jwksURL: http://dex.dex.svc:5557/keys
oidcUsernameClaim: email
machineAudience: kagent
machineCallers: [agent-platform/workspace-manager]
sessionReader: agent-platform/klaus-gateway
includeNamespaces: [public-agents]
chartRelease: 2.0.0
`)
	require.NoError(t, err)
	require.Equal(t, []string{"agent-platform/workspace-manager"}, o.GetMachineCallers())
	require.Equal(t, []string{publicAgentsNamespace}, o.GetIncludeNamespaces())
	require.Equal(t, "http://dex.dex.svc:5557/keys", o.GetOidcIssuers()[0].GetJwksUrl())
	require.Equal(t, "agent-platform/klaus-gateway", o.GetSessionReader())
}

func TestExplicitFlagOverrides(t *testing.T) {
	t.Setenv("KAGENT_EXTENSIONS_OIDC_USERNAME_CLAIM", "ignored")
	o, err := parse(t, issuerConfig+`
oidc_username_claim: preferred_username
oidc_groups_claim: custom_groups
authorization_mode: invalid
include_namespaces: [public-agents]
machine_callers: [agent-platform/workspace-manager]
check_config: true
allow_version_skew: true
log_level: warn
`,
		"--oidc-groups-claim=", "--authorization-mode", "kubernetes",
		"--machine-caller", "backstage/backstage,tools/runner", "--machine-caller", "tools/other",
		"--include-namespace=", "--check-config=false", "--allow-version-skew=false",
		"--log-level", "debug", "--token-review-cache-ttl", "0s",
		"--oidc-issuers", `[{"issuer":"https://other.example.com"}]`,
	)
	require.NoError(t, err)
	require.Equal(t, "preferred_username", o.GetOidcUsernameClaim())
	require.Empty(t, o.GetOidcGroupsClaim())
	require.Equal(t, authorizationModeKubernetes, o.GetAuthorizationMode())
	require.Equal(t, []string{"backstage/backstage", "tools/runner", "tools/other"}, o.GetMachineCallers())
	require.Empty(t, o.GetIncludeNamespaces())
	require.False(t, o.GetCheckConfig())
	require.False(t, o.GetAllowVersionSkew())
	require.Equal(t, "debug", o.GetLogLevel())
	require.Zero(t, o.GetTokenReviewCacheTtl().AsDuration())
	require.Equal(t, "https://other.example.com", o.GetOidcIssuers()[0].GetIssuer())
}

func TestExtensionsConfigRejectsInvalidInput(t *testing.T) {
	for _, test := range []struct {
		name, yaml, reason string
	}{
		{"missing issuers", "chart_release: 2.0.0-rc.1", "oidc_issuers"},
		{"empty issuer", "oidc_issuers: [{}]\nallow_version_skew: true", "issuer"},
		{"duplicate issuer", "oidc_issuers: [{issuer: a}, {issuer: a}]\nallow_version_skew: true", "issuer URLs must be unique"},
		{"empty audience", "oidc_issuers: [{issuer: a, audiences: ['']}]\nallow_version_skew: true", "audiences"},
		{"unknown key", issuerConfig + "authorizaton_mode: noop", unknownFieldError},
		{"unknown nested key", "oidc_issuers: [{issuer: a, audience: []}]", unknownFieldError},
		{"duplicate key", issuerConfig + "chart_release: other", "already set"},
		{"invalid authorization", issuerConfig + "authorization_mode: rbac", "authorization_mode"},
		{"missing machine audience", issuerConfig + "machine_callers: [tools/runner]\nmachine_audience: ''", "need an audience"},
		{"invalid account", issuerConfig + "machine_callers: [Bad/team]", "machine_callers"},
		{"invalid reader", issuerConfig + "session_reader: /klaus-gateway", "session_reader"},
		{"reader is a machine caller", issuerConfig + "machine_callers: [tools/reader]\nsession_reader: tools/reader", "must not also be a machine caller"},
		{"negative review TTL", issuerConfig + "token_review_cache_ttl: -1s", "token_review_cache_ttl"},
		{"review TTL exceeds Go duration", issuerConfig + "token_review_cache_ttl: 9223372037s", "token_review_cache_ttl"},
		{"invalid include namespace", issuerConfig + "include_namespaces: [Bad]", "include_namespaces"},
		{"negative decision TTL", issuerConfig + "authorization_decision_ttl: -1s", "authorization_decision_ttl"},
		{"missing chart release", "oidc_issuers: [{issuer: a}]", "chart_release"},
		{"inline credential", issuerConfig + "egress_credentials: [{origin: https://example.com, token: inline}]", unknownFieldError},
		{"Kubernetes secret binding", issuerConfig + "egress_credentials: [{origin: https://example.com, uri: 'ate-secret://k8s.io/default/name/key'}]", "external ate-secret URI"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := parse(t, test.yaml)
			require.ErrorContains(t, err, test.reason)
		})
	}
}

func TestExtensionsConfigRefusesInvalidFlags(t *testing.T) {
	for _, arguments := range [][]string{
		{"--authorization-mode-typo", "x"},
		{"extra"},
		{"--token-review-cache-ttl", "soon"},
		{"--oidc-issuers", `[{"issuer":"a","audience":["x"]}]`},
		{"--oidc-issuers", `[], "authorizationMode":"noop"`},
		{"--migrate-only"},
		{"--convert-crs=backup"},
	} {
		_, err := parse(t, issuerConfig, arguments...)
		require.Error(t, err, arguments)
	}
}

func TestExtensionsConfigFilePath(t *testing.T) {
	o, err := parse(t, issuerConfig+"config: controller.yaml")
	require.NoError(t, err)
	require.True(t, filepath.IsAbs(o.GetConfig()))
	require.Equal(t, "controller.yaml", filepath.Base(o.GetConfig()))
	o, err = parse(t, issuerConfig+"config: controller.yaml", "--config", "override.yaml")
	require.NoError(t, err)
	require.Equal(t, "override.yaml", o.GetConfig())
}

func TestAuthorizerConfigRefusesBadSelector(t *testing.T) {
	o, err := parse(t, issuerConfig+"namespace_selector: 'a in (b'")
	require.NoError(t, err)
	_, err = o.authorizerConfig(nil)
	require.ErrorContains(t, err, "namespace_selector")
}

func TestEgressCompilerRefusesDuplicateBinding(t *testing.T) {
	o, err := parse(t, issuerConfig, "--egress-credentials", `[
		{"origin":"https://github.com","uri":"ate-secret://muster.example/github/git"},
		{"origin":"https://GitHub.com.:443/","header":"Authorization","uri":"ate-secret://muster.example/github/api"}
	]`)
	require.NoError(t, err)
	_, err = o.egressPolicyCompilers()
	require.ErrorContains(t, err, "bound twice")
}

func TestBuild(t *testing.T) {
	clientset := fake.NewClientset()
	o, err := parse(t, issuerConfig, "--machine-caller", "agent-platform/workspace-manager")
	require.NoError(t, err)
	authenticator, authorizer, err := build(o, clientset, []string{"team-a"})
	require.NoError(t, err)
	require.IsType(t, &authn.Authenticator{}, authenticator)
	require.IsType(t, &authz.Authorizer{}, authorizer)

	o, err = parse(t, issuerConfig, "--authorization-mode", "noop")
	require.NoError(t, err)
	_, authorizer, err = build(o, clientset, nil)
	require.NoError(t, err)
	require.Equal(t, auth.NoopAuthorizer{}, authorizer)
	compilers, err := o.egressPolicyCompilers()
	require.NoError(t, err)
	require.Empty(t, compilers)
}
