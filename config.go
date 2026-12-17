package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"github.com/kagent-dev/kagent/go/core/pkg/config"
	"github.com/kagent-dev/kagent/go/core/pkg/egresspolicy"
	"google.golang.org/protobuf/types/known/durationpb"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/giantswarm/kagent-extensions/internal/authn"
	"github.com/giantswarm/kagent-extensions/internal/authz"
	configv1 "github.com/giantswarm/kagent-extensions/internal/config/gen/kagent/extensions/config/v1"
	"github.com/giantswarm/kagent-extensions/internal/egress"
)

const (
	authorizationModeKubernetes = "kubernetes"
	authorizationModeNoop       = "noop"
	defaultExtensionsConfig     = "/etc/kagent-extensions/extensions.yaml"
	defaultControllerConfig     = "/etc/kagent/controller.yaml"
)

type options struct {
	*configv1.ExtensionsConfig
}

type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*l = append(*l, item)
		}
	}
	return nil
}

func parseOptions(flags *flag.FlagSet, arguments []string) (options, error) {
	path := flags.String("extensions-config", defaultExtensionsConfig, "Extensions configuration file.")
	overrides := map[string]func(*configv1.ExtensionsConfig){}
	stringFlag := func(name, usage string, set func(*configv1.ExtensionsConfig, *string)) {
		value := flags.String(name, "", usage)
		overrides[name] = func(settings *configv1.ExtensionsConfig) { set(settings, value) }
	}
	stringFlag("oidc-username-claim", "Claim for a person's user ID.", func(s *configv1.ExtensionsConfig, v *string) { s.OidcUsernameClaim = v })
	stringFlag("oidc-groups-claim", "Claim for a person's groups. Empty gives people no groups.", func(s *configv1.ExtensionsConfig, v *string) { s.OidcGroupsClaim = v })
	stringFlag("oidc-username-prefix", "Prefix for a person's user ID in RBAC reviews.", func(s *configv1.ExtensionsConfig, v *string) { s.OidcUsernamePrefix = *v })
	stringFlag("oidc-groups-prefix", "Prefix for a person's groups in RBAC reviews.", func(s *configv1.ExtensionsConfig, v *string) { s.OidcGroupsPrefix = *v })
	stringFlag("machine-audience", "Audience of machine callers' ServiceAccount tokens.", func(s *configv1.ExtensionsConfig, v *string) { s.MachineAudience = v })
	stringFlag("session-reader", "ServiceAccount <namespace>/<name> admitted to get a Session by ID.", func(s *configv1.ExtensionsConfig, v *string) { s.SessionReader = *v })
	stringFlag("authorization-mode", "kubernetes reviews calls against RBAC. noop admits every authenticated caller.", func(s *configv1.ExtensionsConfig, v *string) { s.AuthorizationMode = v })
	stringFlag("namespace-selector", "Label selector for the namespace roster when watchNamespaces is empty.", func(s *configv1.ExtensionsConfig, v *string) { s.NamespaceSelector = *v })
	stringFlag("config", "The kagent chart's controller configuration file.", func(s *configv1.ExtensionsConfig, v *string) { s.Config = v })
	stringFlag("log-level", "Override logging.level in the controller configuration.", func(s *configv1.ExtensionsConfig, v *string) { s.LogLevel = v })
	stringFlag("chart-release", "Release of the kagent chart the controller runs under.", func(s *configv1.ExtensionsConfig, v *string) { s.ChartRelease = *v })

	var machineCallers, includedNamespaces stringList
	flags.Var(&machineCallers, "machine-caller", "Machine caller <namespace>/<name>. Repeat or separate with commas.")
	flags.Var(&includedNamespaces, "include-namespace", "Namespace to include in collection reads. Repeat or separate with commas.")
	overrides["machine-caller"] = func(s *configv1.ExtensionsConfig) { s.MachineCallers = machineCallers }
	overrides["include-namespace"] = func(s *configv1.ExtensionsConfig) { s.IncludeNamespaces = includedNamespaces }

	reviewTTL := flags.Duration("token-review-cache-ttl", authn.DefaultReviewCacheTTL, "How long to remember an authenticated ServiceAccount token.")
	decisionTTL := flags.Duration("authorization-decision-ttl", authz.DefaultDecisionTTL, "How long to reuse a SubjectAccessReview answer.")
	overrides["token-review-cache-ttl"] = func(s *configv1.ExtensionsConfig) { s.TokenReviewCacheTtl = durationpb.New(*reviewTTL) }
	overrides["authorization-decision-ttl"] = func(s *configv1.ExtensionsConfig) { s.AuthorizationDecisionTtl = durationpb.New(*decisionTTL) }

	check := flags.Bool("check-config", false, "Validate the configuration and the files it names, then exit.")
	allowSkew := flags.Bool("allow-version-skew", false, "Allow a kagent chart of another release.")
	overrides["check-config"] = func(s *configv1.ExtensionsConfig) { s.CheckConfig = *check }
	overrides["allow-version-skew"] = func(s *configv1.ExtensionsConfig) { s.AllowVersionSkew = *allowSkew }

	var issuers, credentials configv1.ExtensionsConfig
	flags.Func("oidc-issuers", "JSON list of OIDC issuers and their audiences and JWKS URLs.", func(value string) error {
		return decodeListFlag(value, "oidc_issuers", &issuers)
	})
	flags.Func("egress-credentials", "JSON list of egress credential bindings.", func(value string) error {
		return decodeListFlag(value, "egress_credentials", &credentials)
	})
	overrides["oidc-issuers"] = func(s *configv1.ExtensionsConfig) { s.OidcIssuers = issuers.GetOidcIssuers() }
	overrides["egress-credentials"] = func(s *configv1.ExtensionsConfig) { s.EgressCredentials = credentials.GetEgressCredentials() }

	if err := flags.Parse(arguments); err != nil {
		return options{}, err
	}
	if flags.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	settings := &configv1.ExtensionsConfig{}
	if err := config.Load(*path, settings); err != nil {
		return options{}, err
	}
	if settings.Config != nil {
		settings.Config = new(config.FilePath(*path, settings.GetConfig()))
	}
	flags.Visit(func(f *flag.Flag) {
		if apply := overrides[f.Name]; apply != nil {
			apply(settings)
		}
	})
	defaultExtensions(settings)
	if err := config.Validate(settings); err != nil {
		return options{}, fmt.Errorf("%s: %w", *path, err)
	}
	return options{settings}, nil
}

func defaultExtensions(settings *configv1.ExtensionsConfig) {
	if settings.Config == nil {
		settings.Config = new(defaultControllerConfig)
	}
	if settings.OidcUsernameClaim == nil {
		settings.OidcUsernameClaim = new("email")
	}
	if settings.OidcGroupsClaim == nil {
		settings.OidcGroupsClaim = new("groups")
	}
	if settings.MachineAudience == nil {
		settings.MachineAudience = new("kagent")
	}
	if settings.AuthorizationMode == nil {
		settings.AuthorizationMode = new(authorizationModeKubernetes)
	}
	if settings.TokenReviewCacheTtl == nil {
		settings.TokenReviewCacheTtl = durationpb.New(authn.DefaultReviewCacheTTL)
	}
	if settings.AuthorizationDecisionTtl == nil {
		settings.AuthorizationDecisionTtl = durationpb.New(authz.DefaultDecisionTTL)
	}
}

func decodeListFlag(value, field string, dst *configv1.ExtensionsConfig) error {
	value = strings.TrimSpace(value)
	if value == "" {
		value = "[]"
	}
	if !strings.HasPrefix(value, "[") || !json.Valid([]byte(value)) {
		return fmt.Errorf("expected a JSON list")
	}
	return config.Decode(fmt.Appendf(nil, `{"%s": %s}`, field, value), dst)
}

func (o options) authenticatorConfig() (authn.Config, error) {
	settings := authn.Config{
		UsernameClaim: o.GetOidcUsernameClaim(), GroupsClaim: o.GetOidcGroupsClaim(),
		UsernamePrefix: o.GetOidcUsernamePrefix(), GroupsPrefix: o.GetOidcGroupsPrefix(),
		MachineAudience: o.GetMachineAudience(), ReviewCacheTTL: o.GetTokenReviewCacheTtl().AsDuration(),
	}
	for _, issuer := range o.GetOidcIssuers() {
		settings.Issuers = append(settings.Issuers, authn.Issuer{
			URL: issuer.GetIssuer(), Audiences: issuer.GetAudiences(), JWKSURL: issuer.GetJwksUrl(),
		})
	}
	for _, caller := range o.GetMachineCallers() {
		user, err := authn.ServiceAccountUser(caller)
		if err != nil {
			return authn.Config{}, fmt.Errorf("machine_callers %q: %w", caller, err)
		}
		settings.MachineCallers = append(settings.MachineCallers, user)
	}
	if reader := o.GetSessionReader(); reader != "" {
		user, err := authn.ServiceAccountUser(reader)
		if err != nil {
			return authn.Config{}, fmt.Errorf("session_reader %q: %w", reader, err)
		}
		settings.SessionReader = user
	}
	return settings, nil
}

func (o options) authorizerConfig(watchNamespaces []string) (authz.Config, error) {
	selector, err := labels.Parse(o.GetNamespaceSelector())
	if err != nil {
		return authz.Config{}, fmt.Errorf("namespace_selector %q: %w", o.GetNamespaceSelector(), err)
	}
	return authz.Config{
		Namespaces: watchNamespaces, NamespaceSelector: selector,
		IncludedNamespaces: o.GetIncludeNamespaces(), DecisionTTL: o.GetAuthorizationDecisionTtl().AsDuration(),
	}, nil
}

func (o options) egressPolicyCompilers() ([]egresspolicy.Compiler, error) {
	if len(o.GetEgressCredentials()) == 0 {
		return nil, nil
	}
	credentials := make([]egress.Credential, 0, len(o.GetEgressCredentials()))
	for _, credential := range o.GetEgressCredentials() {
		credentials = append(credentials, egress.Credential{
			Origin: credential.GetOrigin(), PathPrefix: credential.GetPathPrefix(), Header: credential.GetHeader(),
			Prefix: credential.GetPrefix(), URI: credential.GetUri(),
		})
	}
	compiler, err := egress.New(credentials)
	if err != nil {
		return nil, fmt.Errorf("egress_credentials: %w", err)
	}
	return []egresspolicy.Compiler{compiler}, nil
}
