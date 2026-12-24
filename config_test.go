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
)

const unknownFieldError = "unknown field"

// publicAgentsNamespace is the namespace of public agents the platform includes.
const publicAgentsNamespace = "public-agents"

const issuerConfig = `oidc_issuers:
  - issuer: https://dex.example.com
    audiences: [oauth2-proxy, backstage, muster, kagent-cli]
    jwksUrl: http://dex.dex.svc:5557/keys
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
allowed_service_accounts: [agent-platform/workspace-manager, agent-platform/agent-manager]
session_reader: agent-platform/klaus-gateway
namespace_selector: agent-platform.giantswarm.io/organization
include_namespaces: [public-agents]
token_review_cache_ttl: 5s
`)
	require.NoError(t, err)
	require.Equal(t, defaultControllerConfig, o.controllerConfig)
	require.False(t, o.checkConfig)
	require.Nil(t, o.logLevel)
	require.Equal(t, authorizationModeKubernetes, o.GetAuthorizationMode())
	authenticator, err := o.authenticatorConfig()
	require.NoError(t, err)
	require.Equal(t, []authn.Issuer{{URL: "https://dex.example.com", Audiences: []string{"oauth2-proxy", "backstage", "muster", "kagent-cli"}, JWKSURL: "http://dex.dex.svc:5557/keys"}}, authenticator.Issuers)
	require.Equal(t, "email", authenticator.UsernameClaim)
	require.Equal(t, "groups", authenticator.GroupsClaim)
	require.Equal(t, "oidc:", authenticator.UsernamePrefix)
	require.Equal(t, "oidc:", authenticator.GroupsPrefix)
	require.Equal(t, "kagent", authenticator.ServiceAccountAudience)
	require.Equal(t, []string{"system:serviceaccount:agent-platform:workspace-manager", "system:serviceaccount:agent-platform:agent-manager"}, authenticator.AllowedServiceAccounts)
	require.Equal(t, "system:serviceaccount:agent-platform:klaus-gateway", authenticator.SessionReader)
	require.Equal(t, 5*time.Second, authenticator.ReviewCacheTTL)

	authorizer, err := o.authorizerConfig([]string{"org-west"})
	require.NoError(t, err)
	require.True(t, authorizer.NamespaceSelector.Matches(labels.Set{"agent-platform.giantswarm.io/organization": "west"}))
	require.False(t, authorizer.NamespaceSelector.Matches(labels.Set{"kubernetes.io/metadata.name": "kube-system"}))
	require.Equal(t, []string{publicAgentsNamespace}, authorizer.IncludedNamespaces)
	require.Equal(t, []string{"org-west"}, authorizer.Namespaces)
	require.Equal(t, authz.DefaultDecisionTTL, authorizer.DecisionTTL)
}

// The documented form uses the protobuf JSON names, as the kagent chart's
// controller.yaml does.
func TestExtensionsConfigJSONNames(t *testing.T) {
	o, err := parse(t, `
oidcIssuers:
  - issuer: https://dex.example.com
    audiences: [kagent]
    jwksUrl: http://dex.dex.svc:5557/keys
oidcUsernameClaim: email
serviceAccountAudience: kagent
allowedServiceAccounts: [agent-platform/workspace-manager]
sessionReader: agent-platform/klaus-gateway
includeNamespaces: [public-agents]
chartRelease: 2.0.0
`)
	require.NoError(t, err)
	require.Equal(t, []string{"agent-platform/workspace-manager"}, o.GetAllowedServiceAccounts())
	require.Equal(t, []string{publicAgentsNamespace}, o.GetIncludeNamespaces())
	require.Equal(t, "http://dex.dex.svc:5557/keys", o.GetOidcIssuers()[0].GetJwksUrl())
	require.Equal(t, "agent-platform/klaus-gateway", o.GetSessionReader())
}

func TestFlags(t *testing.T) {
	o, err := parse(t, issuerConfig+"allow_version_skew: true",
		"--config", "override.yaml", "--log-level", "debug", "--check-config", "--allow-version-skew=false")
	require.NoError(t, err)
	require.Equal(t, "override.yaml", o.controllerConfig)
	require.Equal(t, new("debug"), o.logLevel)
	require.True(t, o.checkConfig)
	require.False(t, o.GetAllowVersionSkew(), "the flag overrides the file")

	o, err = parse(t, issuerConfig+"allow_version_skew: true")
	require.NoError(t, err)
	require.True(t, o.GetAllowVersionSkew())
}

func TestExtensionsConfigRejectsInvalidInput(t *testing.T) {
	for _, test := range []struct {
		name, yaml, reason string
	}{
		{"missing issuers", "chart_release: 2.0.0-rc.1", "oidc_issuers"},
		{"empty issuer", "oidc_issuers: [{}]\nallow_version_skew: true", "issuer"},
		{"duplicate issuer", "oidc_issuers: [{issuer: a, audiences: [x]}, {issuer: a, audiences: [x]}]\nallow_version_skew: true", "issuer URLs must be unique"},
		{"no audiences", "oidc_issuers: [{issuer: a}]\nallow_version_skew: true", "audiences"},
		{"empty audience", "oidc_issuers: [{issuer: a, audiences: ['']}]\nallow_version_skew: true", "audiences"},
		{"unknown key", issuerConfig + "authorizaton_mode: noop", unknownFieldError},
		{"unknown nested key", "oidc_issuers: [{issuer: a, audience: []}]", unknownFieldError},
		{"duplicate key", issuerConfig + "chart_release: other", "already set"},
		{"invalid authorization", issuerConfig + "authorization_mode: rbac", "authorization_mode"},
		{"missing ServiceAccount audience", issuerConfig + "allowed_service_accounts: [tools/runner]\nservice_account_audience: ''", "need an audience"},
		{"invalid account", issuerConfig + "allowed_service_accounts: [Bad/team]", "allowed_service_accounts"},
		{"invalid reader", issuerConfig + "session_reader: /klaus-gateway", "session_reader"},
		{"reader is an allowed ServiceAccount", issuerConfig + "allowed_service_accounts: [tools/reader]\nsession_reader: tools/reader", "must not also be an allowed ServiceAccount"},
		{"negative review TTL", issuerConfig + "token_review_cache_ttl: -1s", "token_review_cache_ttl"},
		{"review TTL exceeds Go duration", issuerConfig + "token_review_cache_ttl: 9223372037s", "token_review_cache_ttl"},
		{"invalid include namespace", issuerConfig + "include_namespaces: [Bad]", "include_namespaces"},
		{"negative decision TTL", issuerConfig + "authorization_decision_ttl: -1s", "authorization_decision_ttl"},
		{"missing chart release", "oidc_issuers: [{issuer: a, audiences: [x]}]", "chart_release"},
		{"process option", issuerConfig + "log_level: debug", unknownFieldError},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := parse(t, test.yaml)
			require.ErrorContains(t, err, test.reason)
		})
	}
}

func TestExtensionsConfigRefusesInvalidFlags(t *testing.T) {
	for _, arguments := range [][]string{
		{"--authorization-mode", "noop"},
		{"extra"},
		{"--migrate-only"},
		{"--convert-crs=backup"},
	} {
		_, err := parse(t, issuerConfig, arguments...)
		require.Error(t, err, arguments)
	}
}

func TestAuthorizerConfigRefusesBadSelector(t *testing.T) {
	o, err := parse(t, issuerConfig+"namespace_selector: 'a in (b'")
	require.NoError(t, err)
	_, err = o.authorizerConfig(nil)
	require.ErrorContains(t, err, "namespace_selector")
}

func TestBuild(t *testing.T) {
	clientset := fake.NewClientset()
	o, err := parse(t, issuerConfig+"allowed_service_accounts: [agent-platform/workspace-manager]")
	require.NoError(t, err)
	authenticator, authorizer, err := build(o, clientset, []string{"team-a"})
	require.NoError(t, err)
	require.IsType(t, &authn.Authenticator{}, authenticator)
	require.IsType(t, &authz.Authorizer{}, authorizer)

	o, err = parse(t, issuerConfig+"authorization_mode: noop")
	require.NoError(t, err)
	_, authorizer, err = build(o, clientset, nil)
	require.NoError(t, err)
	require.Equal(t, auth.NoopAuthorizer{}, authorizer)
}
