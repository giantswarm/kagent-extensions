package egress

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/kagent-dev/kagent/go/core/pkg/egresspolicy"
	"github.com/stretchr/testify/require"
	ateapipb "go.ate.dev/substrate/api/ateapi/v1"
	"google.golang.org/protobuf/proto"
)

func parseCredentials(raw string) (*CredentialCompiler, error) {
	var credentials []Credential
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credentials); err != nil {
		return nil, err
	}
	return New(credentials)
}

const (
	atespace            = "org-acme"
	githubHost          = "github.com"
	authorizationHeader = "authorization"
	bearerPrefix        = "Bearer "
)

// github is the list agent-platform renders for a GitHub provider instance:
// muster answers git with Basic and the API with Bearer.
const github = `[
  {"origin": "https://github.com", "prefix": "Basic ", "uri": "ate-secret://muster.giantswarm.io/github/git"},
  {"origin": "https://api.github.com", "prefix": "Bearer ", "uri": "ate-secret://muster.giantswarm.io/github/api"}
]`

// gitlab serves git with Basic on the host and its API with Bearer under /api/.
const gitlab = `[
  {"origin": "https://gitlab.example.com", "prefix": "Basic ", "uri": "ate-secret://muster.giantswarm.io/gitlab/git"},
  {"origin": "https://gitlab.example.com", "pathPrefix": "/api/", "prefix": "Bearer ", "uri": "ate-secret://muster.giantswarm.io/gitlab/api"}
]`

// granted is a policy as kagent compiles it: one HTTPS rule per granted
// origin, with no effects.
func granted(hosts ...string) *ateapipb.EgressPolicy {
	policy := &ateapipb.EgressPolicy{Metadata: &ateapipb.ResourceMetadata{Atespace: atespace, Name: "default"}}
	for _, host := range hosts {
		policy.Rules = append(policy.Rules, httpsRule(host, 443, nil))
	}
	return policy
}

func httpsRule(host string, port int32, effects *ateapipb.HttpRuleEffects) *ateapipb.EgressRule {
	return &ateapipb.EgressRule{Https: &ateapipb.HttpsRule{Hostnames: []string{host}, Ports: &ateapipb.Ports{Numbers: []int32{port}}, Effects: effects}}
}

func header(name, prefix, uri string) *ateapipb.CredentialHeader {
	return &ateapipb.CredentialHeader{Header: name, Prefix: prefix, CredentialUri: uri}
}

func compile(t *testing.T, raw string, policy *ateapipb.EgressPolicy) *ateapipb.EgressPolicy {
	t.Helper()
	credentials, err := parseCredentials(raw)
	require.NoError(t, err)
	require.NoError(t, credentials.Compile(t.Context(), egresspolicy.Input{Atespace: atespace}, policy))
	requireUniqueHeaders(t, policy)
	return policy
}

func TestCompileAddsCredentialsToGrantedOrigins(t *testing.T) {
	policy := compile(t, github, granted("github.com", "api.github.com", "proxy.golang.org"))

	want := granted("github.com", "api.github.com", "proxy.golang.org")
	want.Rules[0].GetHttps().Effects = &ateapipb.HttpRuleEffects{ReplaceHeaders: []*ateapipb.CredentialHeader{header(authorizationHeader, "Basic ", "ate-secret://muster.giantswarm.io/github/git")}}
	want.Rules[1].GetHttps().Effects = &ateapipb.HttpRuleEffects{ReplaceHeaders: []*ateapipb.CredentialHeader{header(authorizationHeader, "Bearer ", "ate-secret://muster.giantswarm.io/github/api")}}
	require.True(t, proto.Equal(want, policy), "got %v", policy)
}

// An Agent that selects no EgressPolicy granting a forge reaches none, and the
// compiler neither grants the origin nor adds a credential.
func TestCompileGrantsNothing(t *testing.T) {
	for name, policy := range map[string]*ateapipb.EgressPolicy{
		"no rule":            granted(),
		"other origin":       granted("proxy.golang.org"),
		"other port":         {Rules: []*ateapipb.EgressRule{httpsRule(githubHost, 8443, nil)}},
		"wildcard":           granted("*.github.com"),
		"plain HTTP":         {Rules: []*ateapipb.EgressRule{{Http: &ateapipb.HttpRule{Hostnames: []string{githubHost}, Ports: &ateapipb.Ports{Numbers: []int32{443}}}}}},
		"rule of many hosts": {Rules: []*ateapipb.EgressRule{{Https: &ateapipb.HttpsRule{Hostnames: []string{githubHost, "api.github.com"}, Ports: &ateapipb.Ports{Numbers: []int32{443}}}}}},
		"rule of many ports": {Rules: []*ateapipb.EgressRule{{Https: &ateapipb.HttpsRule{Hostnames: []string{githubHost}, Ports: &ateapipb.Ports{Numbers: []int32{443, 8443}}}}}},
	} {
		before := proto.CloneOf(policy)
		compile(t, github, policy)
		require.True(t, proto.Equal(before, policy), "%s: got %v", name, policy)
	}
}

func TestCompilePathPrefixedCredentialBesideTheHostOne(t *testing.T) {
	policy := compile(t, gitlab, granted("gitlab.example.com"))

	effects := policy.GetRules()[0].GetHttps().GetEffects()
	require.True(t, proto.Equal(&ateapipb.HttpRuleEffects{
		ReplaceHeaders: []*ateapipb.CredentialHeader{header(authorizationHeader, "Basic ", "ate-secret://muster.giantswarm.io/gitlab/git")},
		PathHeaderReplacements: []*ateapipb.HttpPathHeaderReplacements{{
			PathPrefix: "/api/", ReplaceHeaders: []*ateapipb.CredentialHeader{header(authorizationHeader, "Bearer ", "ate-secret://muster.giantswarm.io/gitlab/api")},
		}},
	}, effects), "got %v", effects)
}

// A credential the Agent's own EgressPolicy binds (a Secret or an Actor JWT)
// stays: the explicit binding wins, and a second header would make the policy
// invalid and deny the actor everything.
func TestCompileKeepsTheAgentsOwnCredential(t *testing.T) {
	own := header("Authorization", "token ", "ate-secret://k8s.io/default/org-acme/github-token/token")
	actorJWT := &ateapipb.CredentialHeader{Header: authorizationHeader, Prefix: bearerPrefix, ActorJwt: &ateapipb.ActorJwtSource{Audiences: []string{"gitlab"}, ExpirationSeconds: 300}}
	policy := &ateapipb.EgressPolicy{Rules: []*ateapipb.EgressRule{
		httpsRule(githubHost, 443, &ateapipb.HttpRuleEffects{ReplaceHeaders: []*ateapipb.CredentialHeader{own}}),
		httpsRule("gitlab.example.com", 443, &ateapipb.HttpRuleEffects{PathHeaderReplacements: []*ateapipb.HttpPathHeaderReplacements{{PathPrefix: "/api/", ReplaceHeaders: []*ateapipb.CredentialHeader{actorJWT}}}}),
	}}

	compile(t, github, policy)
	compile(t, gitlab, policy)

	require.True(t, proto.Equal(own, policy.GetRules()[0].GetHttps().GetEffects().GetReplaceHeaders()[0]))
	require.Len(t, policy.GetRules()[0].GetHttps().GetEffects().GetReplaceHeaders(), 1)
	gitlabEffects := policy.GetRules()[1].GetHttps().GetEffects()
	require.Len(t, gitlabEffects.GetPathHeaderReplacements(), 1)
	require.True(t, proto.Equal(actorJWT, gitlabEffects.GetPathHeaderReplacements()[0].GetReplaceHeaders()[0]), "the Agent's /api/ credential stays")
	require.Equal(t, "ate-secret://muster.giantswarm.io/gitlab/git", gitlabEffects.GetReplaceHeaders()[0].GetCredentialUri(), "the host-wide git credential is added beside it")
}

// kagent may compile an actor's policy more than once; the result is the same.
func TestCompileIsIdempotent(t *testing.T) {
	once := compile(t, gitlab, compile(t, github, granted("github.com", "api.github.com", "gitlab.example.com")))
	twice := compile(t, gitlab, compile(t, github, proto.CloneOf(once)))
	require.True(t, proto.Equal(once, twice), "got %v", twice)
}

// A tokenPassthrough target is checked by kagent at origin level once any
// compiler ran: an entry without a path prefix for its origin and header binds
// it, a path-scoped entry does not, and a target no entry names stays unbound.
func TestCompileGatewayTargets(t *testing.T) {
	target := egresspolicy.GatewayTarget{Origin: "https://mcp.example.com:443", Header: authorizationHeader, Prefix: bearerPrefix}
	input := egresspolicy.Input{Atespace: atespace, GatewayTargets: []egresspolicy.GatewayTarget{target}}
	for name, test := range map[string]struct {
		raw      string
		hostWide bool
		scoped   bool
	}{
		"no entry for the origin": {raw: github},
		"entry for the origin":    {raw: `[{"origin": "https://mcp.example.com", "prefix": "Bearer ", "uri": "ate-secret://muster.giantswarm.io/mcp/api"}]`, hostWide: true},
		"path-scoped entry":       {raw: `[{"origin": "https://mcp.example.com", "pathPrefix": "/mcp/", "prefix": "Bearer ", "uri": "ate-secret://muster.giantswarm.io/mcp/api"}]`, scoped: true},
	} {
		t.Run(name, func(t *testing.T) {
			credentials, err := parseCredentials(test.raw)
			require.NoError(t, err)
			policy := granted("mcp.example.com")
			require.NoError(t, credentials.Compile(t.Context(), input, policy))
			effects := policy.GetRules()[0].GetHttps().GetEffects()
			require.Equal(t, test.hostWide, len(effects.GetReplaceHeaders()) == 1, "host-wide header binding the target")
			require.Equal(t, test.scoped, len(effects.GetPathHeaderReplacements()) == 1, "path-scoped header, which leaves the target unbound")
		})
	}
}

// A codex ChatGPT ModelConfig authenticates chatgpt.com with an Actor JWT on
// the whole origin (ModelConfig.spec.actorJwt). The person's ChatGPT login is
// added for /backend-api/codex/ only, where the gateway's longest matching
// path prefix takes precedence over the origin-wide header.
func TestCompileScopesAPersonsLoginUnderTheAgentsOriginWideCredential(t *testing.T) {
	actorJWT := &ateapipb.CredentialHeader{Header: authorizationHeader, Prefix: bearerPrefix, ActorJwt: &ateapipb.ActorJwtSource{Audiences: []string{"chatgpt.com"}, ExpirationSeconds: 300}}
	policy := &ateapipb.EgressPolicy{Rules: []*ateapipb.EgressRule{
		httpsRule("chatgpt.com", 443, &ateapipb.HttpRuleEffects{ReplaceHeaders: []*ateapipb.CredentialHeader{actorJWT}}),
	}}

	compile(t, `[{"origin": "https://chatgpt.com", "pathPrefix": "/backend-api/codex/", "prefix": "Bearer ", "uri": "ate-secret://muster.giantswarm.io/chatgpt/api"}]`, policy)

	effects := policy.GetRules()[0].GetHttps().GetEffects()
	require.Len(t, effects.GetReplaceHeaders(), 1)
	require.True(t, proto.Equal(actorJWT, effects.GetReplaceHeaders()[0]), "the Agent's origin-wide credential stays")
	require.Len(t, effects.GetPathHeaderReplacements(), 1)
	group := effects.GetPathHeaderReplacements()[0]
	require.Equal(t, "/backend-api/codex/", group.GetPathPrefix())
	require.Equal(t, "ate-secret://muster.giantswarm.io/chatgpt/api", group.GetReplaceHeaders()[0].GetCredentialUri())
}

// The URI names a provider instance and what it is for, never a person or a
// Session: muster finds the person from the actor the gateway verified.
func TestCredentialURINamesNoPersonOrSession(t *testing.T) {
	policy := compile(t, github, granted("github.com", "api.github.com"))
	instance := regexp.MustCompile(`^ate-secret://muster\.giantswarm\.io/[a-z0-9-]+/(git|api)$`)
	for _, rule := range policy.GetRules() {
		for _, h := range rule.GetHttps().GetEffects().GetReplaceHeaders() {
			require.Regexp(t, instance, h.GetCredentialUri())
		}
	}
}

func TestParseCanonicalizes(t *testing.T) {
	credentials, err := parseCredentials(`[{"origin": "https://GitHub.com.", "header": "X-Forge-Token", "uri": "ate-secret://muster.giantswarm.io/github/api"},
	  {"origin": "https://git.example.com:8443/", "uri": "ate-secret://muster.giantswarm.io/forge/git"}]`)
	require.NoError(t, err)
	require.Equal(t, []Credential{
		{Origin: "https://github.com:443", Header: "x-forge-token", URI: "ate-secret://muster.giantswarm.io/github/api"},
		{Origin: "https://git.example.com:8443", Header: authorizationHeader, URI: "ate-secret://muster.giantswarm.io/forge/git"},
	}, credentials.credentials)
	require.Equal(t, []hostPort{{"github.com", 443}, {"git.example.com", 8443}}, credentials.hosts)
}

func TestParseRefuses(t *testing.T) {
	entry := func(fields string) string { return "[{" + fields + "}]" }
	const origin, uri = `"origin": "https://github.com"`, `"uri": "ate-secret://muster.giantswarm.io/github/git"`
	for name, raw := range map[string]string{
		"not JSON":              "github.com",
		"empty list":            "[]",
		"unknown field":         entry(origin + `, "url": "x", ` + uri),
		"HTTP origin":           entry(`"origin": "http://github.com", ` + uri),
		"origin with a path":    entry(`"origin": "https://github.com/org", ` + uri),
		"origin with userinfo":  entry(`"origin": "https://alice@github.com", ` + uri),
		"wildcard origin":       entry(`"origin": "https://*.github.com", ` + uri),
		"IP origin":             entry(`"origin": "https://140.82.112.3", ` + uri),
		"refused header":        entry(origin + `, "header": "Cookie", ` + uri),
		"invalid header":        entry(origin + `, "header": "x token", ` + uri),
		"prefix with a newline": entry(origin + `, "prefix": "Basic \n", ` + uri),
		"relative path prefix":  entry(origin + `, "pathPrefix": "api/", ` + uri),
		"dot path prefix":       entry(origin + `, "pathPrefix": "/api/../", ` + uri),
		"no URI":                entry(origin),
		"other scheme":          entry(origin + `, "uri": "https://muster.giantswarm.io/github/git"`),
		"Kubernetes Secret":     entry(origin + `, "uri": "ate-secret://k8s.io/default/org-acme/token/value"`),
		"provider with a port":  entry(origin + `, "uri": "ate-secret://muster.giantswarm.io:443/github/git"`),
		"person in the URI":     entry(origin + `, "uri": "ate-secret://alice@muster.giantswarm.io/github/git"`),
		"query":                 entry(origin + `, "uri": "ate-secret://muster.giantswarm.io/github/git?user=alice"`),
		"fragment":              entry(origin + `, "uri": "ate-secret://muster.giantswarm.io/github/git#alice"`),
		"one path segment":      entry(origin + `, "uri": "ate-secret://muster.giantswarm.io/github"`),
		"empty segment":         entry(origin + `, "uri": "ate-secret://muster.giantswarm.io/github//git"`),
		"encoded path":          entry(origin + `, "uri": "ate-secret://muster.giantswarm.io/git%2Fhub/git"`),
		"same header twice": `[{"origin": "https://github.com", ` + uri + `},
		  {"origin": "https://github.com:443", "header": "AUTHORIZATION", "uri": "ate-secret://muster.giantswarm.io/other/git"}]`,
	} {
		_, err := parseCredentials(raw)
		require.Error(t, err, name)
	}
}

// requireUniqueHeaders holds the invariant kagent checks on every compiled
// policy (substrate.policyHeaders): one header of a name per origin and path
// prefix, on a rule of one hostname and one port.
func requireUniqueHeaders(t *testing.T, policy *ateapipb.EgressPolicy) {
	t.Helper()
	seen := map[string]bool{}
	for _, rule := range policy.GetRules() {
		https := rule.GetHttps()
		effects := https.GetEffects()
		if len(effects.GetReplaceHeaders()) == 0 && len(effects.GetPathHeaderReplacements()) == 0 {
			continue
		}
		require.Len(t, https.GetHostnames(), 1)
		require.Len(t, https.GetPorts().GetNumbers(), 1)
		origin := fmt.Sprintf("%s:%d", https.GetHostnames()[0], https.GetPorts().GetNumbers()[0])
		add := func(prefix string, headers []*ateapipb.CredentialHeader) {
			for _, h := range headers {
				key := origin + prefix + "\x00" + strings.ToLower(h.GetHeader())
				require.False(t, seen[key], "duplicate header %s on %s%s", h.GetHeader(), origin, prefix)
				seen[key] = true
			}
		}
		add("", effects.GetReplaceHeaders())
		for _, group := range effects.GetPathHeaderReplacements() {
			require.NotEmpty(t, group.GetPathPrefix())
			add(group.GetPathPrefix(), group.GetReplaceHeaders())
		}
	}
}
