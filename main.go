package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	configv1 "github.com/kagent-dev/kagent/go/api/gen/kagent/config/v1"
	"github.com/kagent-dev/kagent/go/core/pkg/app"
	"github.com/kagent-dev/kagent/go/core/pkg/auth"
	"github.com/kagent-dev/kagent/go/core/pkg/config"
	"github.com/kagent-dev/kagent/go/core/pkg/egresspolicy"
	"github.com/kagent-dev/kagent/go/core/pkg/migrations"
	"k8s.io/client-go/kubernetes"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/client/config"

	"github.com/giantswarm/kagent-extensions/internal/authn"
	"github.com/giantswarm/kagent-extensions/internal/authz"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	o, err := parseOptions(flag.CommandLine, arguments)
	if err != nil {
		return err
	}
	fork, err := parseForkVersion(forkVersionFile)
	if err != nil {
		return err
	}
	if err := checkChartRelease(fork, o.GetChartRelease(), o.GetAllowVersionSkew()); err != nil {
		return err
	}
	cfg, err := loadControllerConfig(o)
	if err != nil {
		return err
	}
	compilers, err := o.egressPolicyCompilers()
	if err != nil {
		return err
	}
	if o.GetCheckConfig() {
		_, err := o.authenticatorConfig()
		if err != nil {
			return err
		}
		_, err = o.authorizerConfig(cfg.GetKubernetes().GetWatchNamespaces())
		return err
	}
	if err := app.SetupLogger(cfg.GetLogging().GetLevel()); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	clientset, err := kubernetesClientset()
	if err != nil {
		return err
	}
	authenticator, authorizer, err := build(o, clientset, cfg.GetKubernetes().GetWatchNamespaces())
	if err != nil {
		return err
	}
	podTelemetryDefaults(cfg, os.Getenv)
	if err := app.Run(ctx, cfg, controllerOptions(authenticator, authorizer, compilers, cfg.GetDatabase().GetSchema())); err != nil {
		slog.Default().ErrorContext(ctx, "controller stopped", "error", err)
		return err
	}
	return nil
}

// loadControllerConfig reads the kagent chart's controller configuration as
// the fork's own controller does: defaults, validation, paths relative to the
// file, and the Secret files it names readable before anything starts.
func loadControllerConfig(o options) (*configv1.ControllerConfig, error) {
	cfg := &configv1.ControllerConfig{}
	if err := config.Load(o.GetConfig(), cfg); err != nil {
		return nil, err
	}
	config.DefaultController(cfg)
	if o.LogLevel != nil {
		cfg.Logging.Level = o.LogLevel
	}
	if err := config.Validate(cfg); err != nil {
		return nil, err
	}
	if cfg.GetServer().GetAuth().GetServiceAccount() != nil {
		return nil, errors.New("server.auth.serviceAccount is set: the controller would verify ServiceAccount tokens before this binary's authenticator and admit any ServiceAccount; leave it unset and name machine callers in extensions.yaml")
	}
	config.ResolveControllerPaths(cfg, o.GetConfig())
	paths := []string{cfg.GetDatabase().GetReadWrite().GetUrlFile(), cfg.GetPush().GetSigningPrivateKeyFile()}
	// The owner login is unused when migrations are skipped, and its Secret may not be mounted.
	if !cfg.GetDatabase().GetSkipMigrations() {
		paths = append(paths, cfg.GetDatabase().GetOwner().GetUrlFile())
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		if _, err := config.ReadSecret(path); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// controllerOptions are the options the fork's own controller runs with, plus
// the authorizer and the egress policy compilers this binary adds: the line's
// migrations run after the built-in ones in the controller's database schema,
// so a database migrated by this binary is at the same version as one migrated
// by the fork's controller.
func controllerOptions(authenticator auth.AuthProvider, authorizer auth.CollectionAuthorizer, compilers []egresspolicy.Compiler, schema string) app.Options {
	return app.Options{
		Authenticator:         authenticator,
		Authorizer:            authorizer,
		ExtraMigrations:       migrations.LineSources(schema),
		EgressPolicyCompilers: compilers,
	}
}

// build makes the controller's authenticator and authorizer from the flags,
// reviewing with clientset.
func build(o options, clientset kubernetes.Interface, watchNamespaces []string) (auth.AuthProvider, auth.CollectionAuthorizer, error) {
	authenticatorConfig, err := o.authenticatorConfig()
	if err != nil {
		return nil, nil, err
	}
	authenticator, err := authn.New(authenticatorConfig, clientset.AuthenticationV1().TokenReviews())
	if err != nil {
		return nil, nil, fmt.Errorf("configure the authenticator: %w", err)
	}
	if o.GetAuthorizationMode() == authorizationModeNoop {
		return authenticator, auth.NoopAuthorizer{}, nil
	}
	authorizerConfig, err := o.authorizerConfig(watchNamespaces)
	if err != nil {
		return nil, nil, err
	}
	authorizer, err := authz.New(clientset.AuthorizationV1().SubjectAccessReviews(), clientset.CoreV1().Namespaces(), authorizerConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("configure the authorizer: %w", err)
	}
	return authenticator, authorizer, nil
}

func kubernetesClientset() (*kubernetes.Clientset, error) {
	restConfig, err := ctrlconfig.GetConfig()
	if err != nil {
		return nil, fmt.Errorf("load Kubernetes config: %w", err)
	}
	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}
	return clientset, nil
}

// podTelemetryDefaults is the fork controller's: the chart's downward-API
// variables name this pod in the controller's telemetry resource, unless the
// configuration names the attribute itself.
func podTelemetryDefaults(cfg *configv1.ControllerConfig, getenv func(string) string) {
	if cfg.Telemetry.ResourceAttributes == nil {
		cfg.Telemetry.ResourceAttributes = map[string]string{}
	}
	for key, value := range map[string]string{
		"k8s.pod.name":        getenv("K8S_POD_NAME"),
		"k8s.pod.uid":         getenv("K8S_POD_UID"),
		"service.instance.id": getenv("K8S_POD_UID"),
		"k8s.node.name":       getenv("K8S_NODE_NAME"),
		"k8s.namespace.name":  cfg.GetKubernetes().GetNamespace(),
		"k8s.container.name":  "controller",
	} {
		if _, set := cfg.Telemetry.ResourceAttributes[key]; !set && value != "" {
			cfg.Telemetry.ResourceAttributes[key] = value
		}
	}
}
