package main

import (
	"flag"
	"io"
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

const issuers = `[{"issuer":"https://dex.example.com","audiences":["oauth2-proxy","backstage","muster","kagent-cli"],"jwksURL":"http://dex.dex.svc:5557/keys"}]`

const issuersFlag = "--oidc-issuers"

const (
	organizationLabel = "agent-platform.giantswarm.io/organization"
	kagentAudience    = "kagent"
)

func parse(t *testing.T, arguments ...string) (options, error) {
	t.Helper()
	flags := flag.NewFlagSet("kagent-extensions", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return parseOptions(flags, arguments)
}

func TestParseOptions(t *testing.T) {
	o, err := parse(t,
		issuersFlag, issuers,
		"--oidc-username-prefix", "oidc:", "--oidc-groups-prefix", "oidc:",
		"--machine-caller", "agent-platform/workspace-manager,agent-platform/agent-manager",
		"--machine-caller", "backstage/backstage",
		"--session-reader", "agent-platform/klaus-gateway",
		"--namespace-selector", "giantswarm.io/organization",
		"--include-namespace", "agent-platform",
		"--token-review-cache-ttl", "5s",
	)
	require.NoError(t, err)

	authenticatorConfig, err := o.authenticatorConfig()
	require.NoError(t, err)
	require.Equal(t, []authn.Issuer{{URL: "https://dex.example.com", Audiences: []string{"oauth2-proxy", "backstage", "muster", "kagent-cli"}, JWKSURL: "http://dex.dex.svc:5557/keys"}}, authenticatorConfig.Issuers)
	require.Equal(t, "email", authenticatorConfig.UsernameClaim)
	require.Equal(t, "groups", authenticatorConfig.GroupsClaim)
	require.Equal(t, "oidc:", authenticatorConfig.UsernamePrefix)
	require.Equal(t, "oidc:", authenticatorConfig.GroupsPrefix)
	require.Equal(t, kagentAudience, authenticatorConfig.MachineAudience)
	require.Equal(t, []string{
		"system:serviceaccount:agent-platform:workspace-manager",
		"system:serviceaccount:agent-platform:agent-manager",
		"system:serviceaccount:backstage:backstage",
	}, authenticatorConfig.MachineCallers)
	require.Equal(t, "system:serviceaccount:agent-platform:klaus-gateway", authenticatorConfig.SessionReader)
	require.Equal(t, 5*time.Second, authenticatorConfig.ReviewCacheTTL)

	authorizerConfig, err := o.authorizerConfig(nil)
	require.NoError(t, err)
	require.Equal(t, "giantswarm.io/organization", authorizerConfig.NamespaceSelector.String())
	require.Equal(t, []string{"agent-platform"}, authorizerConfig.IncludedNamespaces)
	require.Equal(t, authz.DefaultDecisionTTL, authorizerConfig.DecisionTTL)
}

func TestParseOptionsFromTheEnvironment(t *testing.T) {
	t.Setenv("KAGENT_EXTENSIONS_OIDC_ISSUERS", issuers)
	t.Setenv("KAGENT_EXTENSIONS_MACHINE_CALLER", "agent-platform/workspace-manager,agent-platform/agent-manager")
	t.Setenv("KAGENT_EXTENSIONS_AUTHORIZATION_MODE", "noop")
	t.Setenv("KAGENT_EXTENSIONS_OIDC_USERNAME_CLAIM", "preferred_username")

	o, err := parse(t, "--oidc-username-claim", "email", "--machine-caller", "backstage/backstage")
	require.NoError(t, err)
	require.Equal(t, issuers, o.issuers)
	require.Equal(t, authorizationModeNoop, o.authorizationMode)
	require.Equal(t, "email", o.usernameClaim, "the command line wins")
	require.Equal(t, stringList{"agent-platform/workspace-manager", "agent-platform/agent-manager", "backstage/backstage"}, o.machineCallers)
}

func TestParseOptionsRefusesAnInvalidEnvironment(t *testing.T) {
	t.Setenv("KAGENT_EXTENSIONS_TOKEN_REVIEW_CACHE_TTL", "soon")
	_, err := parse(t)
	require.ErrorContains(t, err, "KAGENT_EXTENSIONS_TOKEN_REVIEW_CACHE_TTL")
}

func TestParseOptionsRefuses(t *testing.T) {
	for name, arguments := range map[string][]string{
		"unknown flag":              {"--authorization-mode-typo", "x"},
		"unknown authorization":     {"--authorization-mode", "rbac"},
		"positional argument":       {issuersFlag, issuers, "extra"},
		"duration that is not one":  {"--token-review-cache-ttl", "soon"},
		"decision TTL not duration": {"--authorization-decision-ttl", "10"},
	} {
		_, err := parse(t, arguments...)
		require.Error(t, err, name)
	}
}

func TestAuthenticatorConfigRefuses(t *testing.T) {
	for name, arguments := range map[string][]string{
		"no issuer":               {},
		"empty issuer list":       {issuersFlag, "[]"},
		"issuers not JSON":        {issuersFlag, "https://dex.example.com"},
		"issuer with typo field":  {issuersFlag, `[{"issuer":"https://dex.example.com","audience":["x"]}]`},
		"machine caller not n/n":  {issuersFlag, issuers, "--machine-caller", "workspace-manager"},
		"session reader not n/n":  {issuersFlag, issuers, "--session-reader", "agent-platform:klaus-gateway"},
		"machine caller in caps":  {issuersFlag, issuers, "--machine-caller", "Agent-Platform/workspace-manager"},
		"session reader empty ns": {issuersFlag, issuers, "--session-reader", "/klaus-gateway"},
	} {
		o, err := parse(t, arguments...)
		require.NoError(t, err, name)
		_, err = o.authenticatorConfig()
		require.Error(t, err, name)
	}
}

func TestAuthorizerConfigRefusesABadSelector(t *testing.T) {
	o, err := parse(t, "--namespace-selector", "a in (b")
	require.NoError(t, err)
	_, err = o.authorizerConfig(nil)
	require.Error(t, err)
}

func TestBuild(t *testing.T) {
	clientset := fake.NewClientset()

	o, err := parse(t, issuersFlag, issuers, "--machine-caller", "agent-platform/workspace-manager")
	require.NoError(t, err)
	authenticator, authorizer, err := build(o, clientset, []string{"team-a"})
	require.NoError(t, err)
	require.IsType(t, &authn.Authenticator{}, authenticator)
	require.IsType(t, &authz.Authorizer{}, authorizer)

	o, err = parse(t, issuersFlag, issuers, "--authorization-mode", "noop")
	require.NoError(t, err)
	_, authorizer, err = build(o, clientset, nil)
	require.NoError(t, err)
	require.Equal(t, auth.NoopAuthorizer{}, authorizer)

	o, err = parse(t, issuersFlag, issuers, "--machine-caller", "agent-platform/klaus-gateway", "--session-reader", "agent-platform/klaus-gateway")
	require.NoError(t, err)
	_, _, err = build(o, clientset, nil)
	require.ErrorContains(t, err, "must not also be a machine caller")
}

// productionEnvironments have the shape of the KAGENT_EXTENSIONS_* settings
// agent-platform renders for the installations (on 1.x, and with the same
// names on 2.0): one with workspaces, organizations and refusal notices on,
// one with none of them. Hosts and client IDs are placeholders.
var productionEnvironments = map[string]map[string]string{
	"with workspaces": {
		"KAGENT_EXTENSIONS_OIDC_ISSUERS":         `[{"audiences":["00000000-0000-4000-8000-000000000001","muster","dex-k8s-authenticator","backstage","kagent","portal-client"],"issuer":"https://dex.installation-a.example.com","jwksURL":"http://dex.giantswarm.svc.cluster.local:5556/keys"}]`,
		"KAGENT_EXTENSIONS_OIDC_USERNAME_CLAIM":  "email",
		"KAGENT_EXTENSIONS_OIDC_GROUPS_CLAIM":    "groups",
		"KAGENT_EXTENSIONS_OIDC_USERNAME_PREFIX": "",
		"KAGENT_EXTENSIONS_OIDC_GROUPS_PREFIX":   "",
		"KAGENT_EXTENSIONS_AUTHORIZATION_MODE":   "kubernetes",
		"KAGENT_EXTENSIONS_NAMESPACE_SELECTOR":   organizationLabel,
		"KAGENT_EXTENSIONS_INCLUDE_NAMESPACE":    "public-agents",
		"KAGENT_EXTENSIONS_MACHINE_AUDIENCE":     kagentAudience,
		"KAGENT_EXTENSIONS_MACHINE_CALLER":       "agent-platform/workspace-manager,agent-platform/agent-platform-operator",
		"KAGENT_EXTENSIONS_SESSION_READER":       "agent-platform/klaus-gateway",
	},
	"without workspaces": {
		"KAGENT_EXTENSIONS_OIDC_ISSUERS":         `[{"audiences":["00000000-0000-4000-8000-000000000002","muster","dex-k8s-authenticator","backstage"],"issuer":"https://dex.installation-b.example.com","jwksURL":"http://dex.giantswarm.svc.cluster.local:5556/keys"}]`,
		"KAGENT_EXTENSIONS_OIDC_USERNAME_CLAIM":  "email",
		"KAGENT_EXTENSIONS_OIDC_GROUPS_CLAIM":    "groups",
		"KAGENT_EXTENSIONS_OIDC_USERNAME_PREFIX": "",
		"KAGENT_EXTENSIONS_OIDC_GROUPS_PREFIX":   "",
		"KAGENT_EXTENSIONS_AUTHORIZATION_MODE":   "kubernetes",
		"KAGENT_EXTENSIONS_NAMESPACE_SELECTOR":   organizationLabel,
		"KAGENT_EXTENSIONS_INCLUDE_NAMESPACE":    "kagent",
		"KAGENT_EXTENSIONS_MACHINE_AUDIENCE":     kagentAudience,
		"KAGENT_EXTENSIONS_SESSION_READER":       "",
	},
}

// Every production authorization setting reaches the authenticator and the
// authorizer as the 1.x controller applied it.
func TestProductionEnvironments(t *testing.T) {
	for installation, environment := range productionEnvironments {
		t.Run(installation, func(t *testing.T) {
			for name, value := range environment {
				t.Setenv(name, value)
			}
			o, err := parse(t)
			require.NoError(t, err)
			require.Equal(t, authorizationModeKubernetes, o.authorizationMode, "KAGENT_AUTHORIZATION_MODE=kubernetes")

			authenticatorConfig, err := o.authenticatorConfig()
			require.NoError(t, err)
			require.Len(t, authenticatorConfig.Issuers, 1, "KAGENT_AUTH_ISSUER")
			issuer := authenticatorConfig.Issuers[0]
			require.Contains(t, issuer.Audiences, "muster", "KAGENT_AUTH_AUDIENCES")
			require.Contains(t, issuer.Audiences, "backstage", "KAGENT_AUTH_AUDIENCES")
			require.Equal(t, "http://dex.giantswarm.svc.cluster.local:5556/keys", issuer.JWKSURL, "KAGENT_AUTH_JWKS_URL over HTTP in the cluster")
			require.Equal(t, "email", authenticatorConfig.UsernameClaim, "KAGENT_AUTH_USER_ID_CLAIM")
			require.Equal(t, "groups", authenticatorConfig.GroupsClaim, "KAGENT_AUTHORIZATION_GROUPS_CLAIM")
			require.Empty(t, authenticatorConfig.UsernamePrefix, "KAGENT_AUTHORIZATION_USERNAME_PREFIX")
			require.Empty(t, authenticatorConfig.GroupsPrefix, "KAGENT_AUTHORIZATION_GROUPS_PREFIX")
			require.Equal(t, kagentAudience, authenticatorConfig.MachineAudience, "KAGENT_AUTHORIZATION_SERVICE_ACCOUNT_TOKEN_AUDIENCE")

			authorizerConfig, err := o.authorizerConfig(nil)
			require.NoError(t, err)
			selector := authorizerConfig.NamespaceSelector
			require.True(t, selector.Matches(labels.Set{organizationLabel: "acme"}), "KAGENT_AUTHORIZATION_NAMESPACE_SELECTOR selects an organization namespace")
			require.False(t, selector.Matches(labels.Set{"kubernetes.io/metadata.name": "kube-system"}), "and no other")
			require.Equal(t, []string{environment["KAGENT_EXTENSIONS_INCLUDE_NAMESPACE"]}, authorizerConfig.IncludedNamespaces, "KAGENT_AUTHORIZATION_INCLUDE_NAMESPACES")

			authenticator, authorizer, err := build(o, fake.NewClientset(), nil)
			require.NoError(t, err)
			require.IsType(t, &authn.Authenticator{}, authenticator)
			require.IsType(t, &authz.Authorizer{}, authorizer)
		})
	}

	withWorkspaces, err := parseEnvironment(t, productionEnvironments["with workspaces"])
	require.NoError(t, err)
	require.Equal(t, []string{"system:serviceaccount:agent-platform:workspace-manager", "system:serviceaccount:agent-platform:agent-platform-operator"}, withWorkspaces.MachineCallers)
	require.Equal(t, "system:serviceaccount:agent-platform:klaus-gateway", withWorkspaces.SessionReader, "KAGENT_AUTHORIZATION_SESSION_READER_SERVICE_ACCOUNT")

	withoutWorkspaces, err := parseEnvironment(t, productionEnvironments["without workspaces"])
	require.NoError(t, err)
	require.Empty(t, withoutWorkspaces.SessionReader, "an empty session reader admits none")
	require.Empty(t, withoutWorkspaces.MachineCallers)
}

// parseEnvironment reads the authenticator configuration of environment in a
// subtest of its own, so no variable of another environment leaks into it.
func parseEnvironment(t *testing.T, environment map[string]string) (config authn.Config, err error) {
	t.Helper()
	t.Run("environment", func(t *testing.T) {
		for name, value := range environment {
			t.Setenv(name, value)
		}
		o, parseErr := parse(t)
		require.NoError(t, parseErr)
		config, err = o.authenticatorConfig()
	})
	return config, err
}

func TestEgressPolicyCompilers(t *testing.T) {
	o, err := parse(t)
	require.NoError(t, err)
	compilers, err := o.egressPolicyCompilers()
	require.NoError(t, err)
	require.Empty(t, compilers, "no credentials registers no compiler")

	t.Setenv("KAGENT_EXTENSIONS_EGRESS_CREDENTIALS", `[{"origin":"https://api.github.com","prefix":"Bearer ","uri":"ate-secret://muster.giantswarm.io/github/api"}]`)
	o, err = parse(t)
	require.NoError(t, err)
	compilers, err = o.egressPolicyCompilers()
	require.NoError(t, err)
	require.Len(t, compilers, 1)
	require.IsType(t, &egress.CredentialCompiler{}, compilers[0])

	o, err = parse(t, "--egress-credentials", `[{"origin":"https://github.com","uri":"ate-secret://k8s.io/default/kagent/token/value"}]`)
	require.NoError(t, err)
	_, err = o.egressPolicyCompilers()
	require.ErrorContains(t, err, "--egress-credentials")
}

func TestParseControllerFlags(t *testing.T) {
	o, err := parse(t)
	require.NoError(t, err)
	require.Equal(t, "/etc/kagent/controller.yaml", o.configPath)
	require.False(t, o.checkConfig)

	t.Setenv("KAGENT_EXTENSIONS_CHART_RELEASE", "2.0.0-rc.1")
	o, err = parse(t, "--config", "/tmp/controller.yaml", "--check-config", "--log-level", "debug")
	require.NoError(t, err)
	require.Equal(t, "/tmp/controller.yaml", o.configPath)
	require.True(t, o.checkConfig)
	require.Equal(t, "debug", o.logLevel)
	require.Equal(t, "2.0.0-rc.1", o.chartRelease)

	// The fork image runs the migration and conversion jobs; this binary
	// refuses their flags rather than starting a controller instead.
	for _, flag := range []string{"--migrate-only", "--convert-crs=backup"} {
		_, err := parse(t, flag)
		require.Error(t, err, flag)
	}
}
