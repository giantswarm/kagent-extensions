package authz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kagent-dev/kagent/go/core/pkg/auth"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// forkResourceTypes reads the resource types the pinned fork's services pass
// to the authorizer: every auth.Resource{Type: ...} literal and the type of
// every kubecrud.NewService and inventoryauth.CollectionMatcher, outside tests. A type held in a variable or a
// field is reached through one of those.
func forkResourceTypes(t *testing.T) []string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/kagent-dev/kagent/go").Output()
	require.NoError(t, err)
	root := strings.TrimSpace(string(out))
	kinds := stringConstants(t, filepath.Join(root, "api", "v1alpha3"))
	imported := map[string]map[string]string{
		"v1alpha3":       kinds,
		"kagentv1alpha3": kinds,
		"auth":           stringConstants(t, filepath.Join(root, "core", "pkg", "auth")),
	}

	found := map[string]bool{}
	err = filepath.WalkDir(filepath.Join(root, "core"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() || entry.Name() == "testdata" {
			return err
		}
		constants := stringConstants(t, path)
		for _, file := range parseDir(t, path) {
			ast.Inspect(file, func(node ast.Node) bool {
				var expr ast.Expr
				switch node := node.(type) {
				case *ast.CompositeLit:
					if selector, ok := node.Type.(*ast.SelectorExpr); ok && isIdent(selector.X, "auth") && selector.Sel.Name == "Resource" {
						for _, element := range node.Elts {
							if pair, ok := element.(*ast.KeyValueExpr); ok && isIdent(pair.Key, "Type") {
								expr = pair.Value
							}
						}
					}
				case *ast.CallExpr:
					if selector, ok := node.Fun.(*ast.SelectorExpr); ok && isIdent(selector.X, "kubecrud") && selector.Sel.Name == "NewService" && len(node.Args) > 0 {
						expr = node.Args[len(node.Args)-1]
					}
					if selector, ok := node.Fun.(*ast.SelectorExpr); ok && isIdent(selector.X, "inventoryauth") && selector.Sel.Name == "CollectionMatcher" && len(node.Args) == 4 {
						expr = node.Args[2]
					}
				}
				if value, ok := resolveString(expr, constants, imported); ok {
					found[value] = true
				}
				return true
			})
		}
		return nil
	})
	require.NoError(t, err)
	types := slices.Sorted(maps.Keys(found))
	require.NotEmpty(t, types, "no auth.Resource literal found under %s/core", root)
	return types
}

func parseDir(t *testing.T, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var files []*ast.File
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, entry.Name()), nil, 0)
		require.NoError(t, err)
		files = append(files, file)
	}
	return files
}

// stringConstants are the package-level string constants and variables of
// the package in dir.
func stringConstants(t *testing.T, dir string) map[string]string {
	t.Helper()
	constants := map[string]string{}
	for _, file := range parseDir(t, dir) {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range general.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok || len(value.Names) != len(value.Values) {
					continue
				}
				for i, name := range value.Names {
					if literal, ok := value.Values[i].(*ast.BasicLit); ok && literal.Kind == token.STRING {
						if unquoted, err := strconv.Unquote(literal.Value); err == nil {
							constants[name.Name] = unquoted
						}
					}
				}
			}
		}
	}
	return constants
}

// resolveString resolves a string literal, a constant of the package itself, or
// a constant of an imported package named by its identifier in imported.
func resolveString(expr ast.Expr, constants map[string]string, imported map[string]map[string]string) (string, bool) {
	switch expr := expr.(type) {
	case *ast.BasicLit:
		value, err := strconv.Unquote(expr.Value)
		return value, err == nil
	case *ast.Ident:
		value, ok := constants[expr.Name]
		return value, ok
	case *ast.SelectorExpr:
		if pkg, ok := expr.X.(*ast.Ident); ok {
			value, ok := imported[pkg.Name][expr.Sel.Name]
			return value, ok
		}
	}
	return "", false
}

func isIdent(expr ast.Expr, name string) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == name
}

// The rules name exactly the resource types the pinned fork's services
// authorize, so that a re-pin that adds one fails here instead of refusing
// every call to it, and one that drops a type drops its rule.
func TestRulesFollowTheFork(t *testing.T) {
	got := slices.Collect(maps.Keys(rules))
	for resource := range unmappedInventory {
		_, err := ruleOf(resource)
		require.Error(t, err)
		got = append(got, resource)
	}
	slices.Sort(got)
	require.Equal(t, forkResourceTypes(t), got)
}

func TestRuleCheck(t *testing.T) {
	agents := schema.GroupResource{Group: apiGroup, Resource: agentsResource}
	tests := []struct {
		resourceType string
		verb         auth.Verb
		resource     auth.Resource
		want         review
		reviewed     bool
	}{
		{agentType, auth.VerbDelete, auth.Resource{Namespace: orgACME, Name: agentName}, review{auth.VerbDelete, agents, orgACME, agentName}, true},
		{agentType, auth.VerbList, auth.Resource{}, review{auth.VerbList, agents, "", ""}, true},
		{sessionType, auth.VerbCreate, auth.Resource{Namespace: orgACME}, review{auth.VerbCreate, sessionsResource, orgACME, ""}, true},
		{sessionType, auth.VerbCreate, auth.Resource{Namespace: orgACME, Name: sessionID}, review{}, false},
		{sessionType, auth.VerbGet, auth.Resource{Name: sessionID}, review{}, false},
		{allCreatorsType, auth.VerbGet, auth.Resource{Namespace: orgACME, Name: sessionID}, review{auth.VerbList, sessionsResource, "", ""}, true},
		{allCreatorsType, auth.VerbList, auth.Resource{}, review{auth.VerbList, sessionsResource, "", ""}, true},
		{checkpointType, auth.VerbCreate, auth.Resource{Name: sessionID}, review{}, false},
	}
	for _, test := range tests {
		r, err := ruleOf(test.resourceType)
		require.NoError(t, err)
		got, reviewed := r.check(test.verb, test.resource)
		require.Equal(t, test.reviewed, reviewed, "%s %s %+v", test.resourceType, test.verb, test.resource)
		require.Equal(t, test.want, got, "%s %s %+v", test.resourceType, test.verb, test.resource)
	}
	_, err := ruleOf("Widget")
	require.ErrorContains(t, err, `unknown resource type "Widget"`)
}

func TestRuleCollection(t *testing.T) {
	for resourceType, want := range map[string]collection{
		agentType:        collectionPerNamespace,
		"PromptTemplate": collectionPerNamespace,
		sessionType:      collectionAll,
		memoryType:       collectionAll,
		"SystemSummary":  collectionNone,
		allCreatorsType:  collectionNone,
	} {
		r, err := ruleOf(resourceType)
		require.NoError(t, err)
		require.Equal(t, want, r.collection(), resourceType)
	}
}
