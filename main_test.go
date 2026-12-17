package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kagent-dev/kagent/go/core/pkg/auth"
	"github.com/kagent-dev/kagent/go/core/pkg/egresspolicy"
	"github.com/kagent-dev/kagent/go/core/pkg/migrations"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/kagent-extensions/internal/authn"
	extensionsv1 "github.com/giantswarm/kagent-extensions/internal/config/gen/kagent/extensions/config/v1"
	"github.com/giantswarm/kagent-extensions/internal/egress"
)

// forkControllerFile is the fork's own controller binary at the pinned commit.
const forkControllerFile = "core/cmd/controller/main.go"

func TestControllerOptions(t *testing.T) {
	authenticator, authorizer := &authn.Authenticator{}, auth.NoopAuthorizer{}
	compilers := []egresspolicy.Compiler{&egress.CredentialCompiler{}}
	for _, schema := range []string{"", "tenant"} {
		options := controllerOptions(authenticator, authorizer, compilers, schema)
		require.Same(t, authenticator, options.Authenticator)
		require.Equal(t, authorizer, options.Authorizer)
		require.Equal(t, compilers, options.EgressPolicyCompilers)
		requireSameSources(t, migrations.LineSources(schema), options.ExtraMigrations, schema)
		require.NotEmpty(t, options.ExtraMigrations[0].Schema, schema)
	}
	require.Nil(t, controllerOptions(authenticator, authorizer, nil, "").EgressPolicyCompilers, "no compiler keeps upstream's unbound gateway targets")
}

// requireSameSources compares migration sources, their PreCheck by the
// function it is: require.Equal never finds two non-nil funcs equal.
func requireSameSources(t *testing.T, want, got []migrations.Source, msg string) {
	t.Helper()
	require.Len(t, got, len(want), msg)
	for i := range want {
		require.Equal(t, funcPointer(want[i].PreCheck), funcPointer(got[i].PreCheck), msg)
		w, g := want[i], got[i]
		w.PreCheck, g.PreCheck = nil, nil
		require.Equal(t, w, g, msg)
	}
}

func funcPointer(f any) uintptr {
	v := reflect.ValueOf(f)
	if v.IsNil() {
		return 0
	}
	return v.Pointer()
}

// ownOptions are the app.Options fields this binary sets beyond the fork
// controller's own.
var ownOptions = []string{"Authorizer", "EgressPolicyCompilers"}

// TestOptionsFollowTheForkController fails when the fork's controller sets an
// app.Options field this binary does not, so a re-pin cannot drop one, or when
// this binary sets one beyond its own.
func TestOptionsFollowTheForkController(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", forkModule).Output()
	require.NoError(t, err)
	path := filepath.Join(strings.TrimSpace(string(out)), forkControllerFile)
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	require.NoError(t, err)

	var fork []string
	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		selector, ok := literal.Type.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Options" {
			return true
		}
		if pkg, ok := selector.X.(*ast.Ident); !ok || pkg.Name != "app" {
			return true
		}
		for _, element := range literal.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				fork = append(fork, pair.Key.(*ast.Ident).Name)
			}
		}
		return true
	})
	require.NotEmpty(t, fork, "%s builds no app.Options literal: compare its options by hand", forkControllerFile)

	options := reflect.ValueOf(controllerOptions(&authn.Authenticator{}, auth.NoopAuthorizer{}, []egresspolicy.Compiler{&egress.CredentialCompiler{}}, ""))
	var ours []string
	for i := range options.NumField() {
		name := options.Type().Field(i).Name
		if !options.Field(i).IsZero() && !slices.Contains(ownOptions, name) {
			ours = append(ours, name)
		}
	}
	fork = slices.DeleteFunc(fork, func(name string) bool { return slices.Contains(ownOptions, name) })
	slices.Sort(fork)
	fork = slices.Compact(fork)
	slices.Sort(ours)
	require.Equal(t, fork, ours)
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "controller.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// database is a controller's database section whose read/write login is in
// a file beside the configuration, as the chart mounts it.
func database(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	url := filepath.Join(dir, "database-readwrite-url")
	require.NoError(t, os.WriteFile(url, []byte("postgres://kagent@db/kagent"), 0o600))
	return "database: {readWrite: {urlFile: " + url + ", role: kagent}, skipMigrations: true}\n"
}

func TestLoadControllerConfig(t *testing.T) {
	cfg, err := loadControllerConfig(options{&extensionsv1.ExtensionsConfig{Config: new(writeConfig(t, database(t)+"kubernetes: {namespace: kagent, watchNamespaces: [org-acme, public-agents]}")), LogLevel: new("debug")}})
	require.NoError(t, err)
	require.Equal(t, []string{"org-acme", publicAgentsNamespace}, cfg.GetKubernetes().GetWatchNamespaces())
	require.Equal(t, "debug", cfg.GetLogging().GetLevel(), "--log-level overrides the file")
}

func TestLoadControllerConfigRefuses(t *testing.T) {
	for name, test := range map[string]struct{ content, reason string }{
		// Upstream's ServiceAccount provider would answer ServiceAccount tokens
		// before this binary's allowlist.
		"service account authentication": {database(t) + "server: {auth: {serviceAccount: {authority: kagent}}}", "server.auth.serviceAccount is set"},
		unknownFieldError:                {database(t) + "loging: {}", "loging"},
		"missing database secret":        {"database: {readWrite: {urlFile: /nonexistent/url, role: kagent}, skipMigrations: true}", "/nonexistent/url"},
		"no database":                    {"{}", "database.read_write"},
	} {
		_, err := loadControllerConfig(options{&extensionsv1.ExtensionsConfig{Config: new(writeConfig(t, test.content))}})
		require.ErrorContains(t, err, test.reason, name)
	}
}
