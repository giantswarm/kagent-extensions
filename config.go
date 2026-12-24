package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/kagent-dev/kagent/go/core/pkg/config"
	"google.golang.org/protobuf/types/known/durationpb"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/giantswarm/kagent-extensions/internal/authn"
	"github.com/giantswarm/kagent-extensions/internal/authz"
	configv1 "github.com/giantswarm/kagent-extensions/internal/config/gen/kagent/extensions/config/v1"
)

const (
	authorizationModeKubernetes = "kubernetes"
	authorizationModeNoop       = "noop"
	defaultExtensionsConfig     = "/etc/kagent-extensions/extensions.yaml"
	defaultControllerConfig     = "/etc/kagent/controller.yaml"
)

// options are the settings of extensions.yaml and the flags of this process.
type options struct {
	*configv1.ExtensionsConfig
	// controllerConfig is the path of the kagent chart's configuration.
	controllerConfig string
	// logLevel overrides the controller configuration's logging.level when set.
	logLevel    *string
	checkConfig bool
}

func parseOptions(flags *flag.FlagSet, arguments []string) (options, error) {
	extensionsConfig := flags.String("extensions-config", defaultExtensionsConfig, "Extensions configuration file.")
	controllerConfig := flags.String("config", defaultControllerConfig, "The kagent chart's controller configuration file.")
	logLevel := flags.String("log-level", "", "Override logging.level in the controller configuration.")
	checkConfig := flags.Bool("check-config", false, "Validate the configuration and the files it names, then exit.")
	allowVersionSkew := flags.Bool("allow-version-skew", false, "Allow a kagent chart of another release. Overrides allowVersionSkew in the extensions configuration.")
	if err := flags.Parse(arguments); err != nil {
		return options{}, err
	}
	if flags.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	settings := &configv1.ExtensionsConfig{}
	if err := config.Load(*extensionsConfig, settings); err != nil {
		return options{}, err
	}
	o := options{ExtensionsConfig: settings, controllerConfig: *controllerConfig, checkConfig: *checkConfig}
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "log-level":
			o.logLevel = logLevel
		case "allow-version-skew":
			settings.AllowVersionSkew = *allowVersionSkew
		}
	})
	defaultExtensions(settings)
	if err := config.Validate(settings); err != nil {
		return options{}, fmt.Errorf("%s: %w", *extensionsConfig, err)
	}
	return o, nil
}

func defaultExtensions(settings *configv1.ExtensionsConfig) {
	if settings.OidcUsernameClaim == nil {
		settings.OidcUsernameClaim = new("email")
	}
	if settings.OidcGroupsClaim == nil {
		settings.OidcGroupsClaim = new("groups")
	}
	if settings.ServiceAccountAudience == nil {
		settings.ServiceAccountAudience = new("kagent")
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

func (o options) authenticatorConfig() (authn.Config, error) {
	settings := authn.Config{
		UsernameClaim: o.GetOidcUsernameClaim(), GroupsClaim: o.GetOidcGroupsClaim(),
		UsernamePrefix: o.GetOidcUsernamePrefix(), GroupsPrefix: o.GetOidcGroupsPrefix(),
		ServiceAccountAudience: o.GetServiceAccountAudience(), ReviewCacheTTL: o.GetTokenReviewCacheTtl().AsDuration(),
	}
	for _, issuer := range o.GetOidcIssuers() {
		settings.Issuers = append(settings.Issuers, authn.Issuer{
			URL: issuer.GetIssuer(), Audiences: issuer.GetAudiences(), JWKSURL: issuer.GetJwksUrl(),
		})
	}
	for _, caller := range o.GetAllowedServiceAccounts() {
		user, err := authn.ServiceAccountUser(caller)
		if err != nil {
			return authn.Config{}, fmt.Errorf("allowed_service_accounts %q: %w", caller, err)
		}
		settings.AllowedServiceAccounts = append(settings.AllowedServiceAccounts, user)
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
