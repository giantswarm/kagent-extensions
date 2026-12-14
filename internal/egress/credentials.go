// Package egress adds credentials from an external credential provider to the
// HTTPS origins an actor's egress policy already grants. It never grants an
// origin: which Agents reach which hosts stays with the EgressPolicy objects
// they select (Agent.spec.egressPolicyRefs).
package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/kagent-dev/kagent/go/core/pkg/egresspolicy"
	ateapipb "go.ate.dev/substrate/api/ateapi/v1"
	"golang.org/x/net/http/httpguts"
	"k8s.io/apimachinery/pkg/util/validation"
)

// secretAuthority is the credential provider of Kubernetes Secrets. Its URIs
// name a Secret key, which an installation-wide binding must never point every
// actor at.
const secretAuthority = "k8s.io"

// Credential is one header the egress gateway replaces on requests to Origin,
// with the value it fetches for URI. The field names are upstream's
// (egress.Credential, EgressAuthentication) and map onto Substrate's
// CredentialHeader{header, prefix, credential_uri}.
type Credential struct {
	// Origin is an exact HTTPS origin, such as https://api.github.com.
	Origin string `json:"origin"`
	// PathPrefix limits the header to request paths under it; empty covers
	// every path of the origin.
	PathPrefix string `json:"pathPrefix,omitempty"`
	// Header is the request header replaced; empty selects Authorization.
	Header string `json:"header,omitempty"`
	// Prefix is put before the fetched value verbatim, such as "Bearer ".
	Prefix string `json:"prefix,omitempty"`
	// URI is the credential the gateway fetches: ate-secret://<provider>/<path>.
	// It names no person and no Session; the provider finds both from the
	// actor the gateway verified.
	URI string `json:"uri"`
}

// CredentialCompiler is an egresspolicy.Compiler that adds each credential to
// the rule of its origin, when the policy already has one.
type CredentialCompiler struct {
	credentials []Credential
	hosts       []hostPort
}

type hostPort struct {
	host string
	port int32
}

var _ egresspolicy.Compiler = (*CredentialCompiler)(nil)

// Parse reads a JSON list of credentials and validates every entry.
func Parse(raw string) (*CredentialCompiler, error) {
	var credentials []Credential
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credentials); err != nil {
		return nil, err
	}
	return New(credentials)
}

// New validates credentials and returns their compiler. Two entries may not
// replace the same header on the same origin and path prefix.
func New(credentials []Credential) (*CredentialCompiler, error) {
	if len(credentials) == 0 {
		return nil, errors.New("no credentials")
	}
	c := &CredentialCompiler{}
	seen := map[string]bool{}
	for _, credential := range credentials {
		canonical, target, err := validate(credential)
		if err != nil {
			return nil, err
		}
		key := canonical.Origin + "\x00" + canonical.PathPrefix + "\x00" + canonical.Header
		if seen[key] {
			return nil, fmt.Errorf("header %s on %s%s is bound twice", canonical.Header, canonical.Origin, canonical.PathPrefix)
		}
		seen[key] = true
		c.credentials = append(c.credentials, canonical)
		c.hosts = append(c.hosts, target)
	}
	return c, nil
}

// Compile adds each credential's header to the HTTPS rule that grants exactly
// its origin. An origin the policy does not grant gets nothing, and a header
// the rule already replaces for the same path prefix is kept as it is: the
// Agent's own credential wins; a path-scoped entry is still added beside an
// origin-wide one, and the gateway applies the longest matching path prefix
// first. With any compiler registered, kagent refuses a policy that leaves a
// tokenPassthrough target (Input.GatewayTargets) without an origin-wide header
// for its origin and header: an entry without a path prefix binds it, a
// path-scoped one does not.
func (c *CredentialCompiler) Compile(_ context.Context, _ egresspolicy.Input, policy *ateapipb.EgressPolicy) error {
	for i, credential := range c.credentials {
		rule := grantingRule(policy, c.hosts[i])
		if rule == nil {
			continue
		}
		if rule.Effects == nil {
			rule.Effects = &ateapipb.HttpRuleEffects{}
		}
		header := &ateapipb.CredentialHeader{Header: credential.Header, Prefix: credential.Prefix, CredentialUri: credential.URI}
		if credential.PathPrefix == "" {
			if !hasHeader(rule.Effects.GetReplaceHeaders(), credential.Header) {
				rule.Effects.ReplaceHeaders = append(rule.Effects.ReplaceHeaders, header)
			}
			continue
		}
		index := slices.IndexFunc(rule.Effects.GetPathHeaderReplacements(), func(group *ateapipb.HttpPathHeaderReplacements) bool {
			return group.GetPathPrefix() == credential.PathPrefix
		})
		if index < 0 {
			rule.Effects.PathHeaderReplacements = append(rule.Effects.PathHeaderReplacements, &ateapipb.HttpPathHeaderReplacements{
				PathPrefix: credential.PathPrefix, ReplaceHeaders: []*ateapipb.CredentialHeader{header},
			})
			continue
		}
		group := rule.Effects.PathHeaderReplacements[index]
		if !hasHeader(group.GetReplaceHeaders(), credential.Header) {
			group.ReplaceHeaders = append(group.ReplaceHeaders, header)
		}
	}
	return nil
}

// grantingRule is the HTTPS rule for exactly target's host and port, the
// shape kagent compiles a granted origin into. A wildcard rule grants no
// credential, as an EgressPolicy refuses authentication on a wildcard origin.
func grantingRule(policy *ateapipb.EgressPolicy, target hostPort) *ateapipb.HttpsRule {
	for _, rule := range policy.GetRules() {
		https := rule.GetHttps()
		if https == nil {
			continue
		}
		if slices.Equal(https.GetHostnames(), []string{target.host}) && slices.Equal(https.GetPorts().GetNumbers(), []int32{target.port}) {
			return https
		}
	}
	return nil
}

func hasHeader(headers []*ateapipb.CredentialHeader, name string) bool {
	return slices.ContainsFunc(headers, func(header *ateapipb.CredentialHeader) bool {
		return strings.EqualFold(header.GetHeader(), name)
	})
}

// validate canonicalizes credential as kagent canonicalizes the credentials
// it compiles (lowercase header, explicit port) and applies the same rules,
// so the policy still validates after this compiler ran.
func validate(credential Credential) (Credential, hostPort, error) {
	target, origin, err := parseOrigin(credential.Origin)
	if err != nil {
		return Credential{}, hostPort{}, err
	}
	credential.Origin = origin
	if credential.Header == "" {
		credential.Header = "authorization"
	}
	credential.Header = strings.ToLower(credential.Header)
	if !validHeader(credential.Header) {
		return Credential{}, hostPort{}, fmt.Errorf("%s: header %q cannot carry a credential", origin, credential.Header)
	}
	if !httpguts.ValidHeaderFieldValue(credential.Prefix) {
		return Credential{}, hostPort{}, fmt.Errorf("%s: prefix %q is not a header value", origin, credential.Prefix)
	}
	if credential.PathPrefix != "" && !validPathPrefix(credential.PathPrefix) {
		return Credential{}, hostPort{}, fmt.Errorf("%s: path prefix %q must start with / and hold no empty, . or .. segment", origin, credential.PathPrefix)
	}
	if err := validURI(credential.URI); err != nil {
		return Credential{}, hostPort{}, fmt.Errorf("%s: %w", origin, err)
	}
	return credential, target, nil
}

// parseOrigin accepts an exact HTTPS origin with a DNS host: a credential is
// never sent in clear text, and a wildcard or an IP address is no origin an
// EgressPolicy authenticates.
func parseOrigin(raw string) (hostPort, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return hostPort{}, "", fmt.Errorf("origin %q: expected https://<DNS host>[:port]", raw)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if _, ipErr := netip.ParseAddr(host); ipErr == nil || len(validation.IsDNS1123Subdomain(host)) != 0 {
		return hostPort{}, "", fmt.Errorf("origin %q: expected a DNS host", raw)
	}
	port := uint64(443)
	if text := u.Port(); text != "" {
		port, err = strconv.ParseUint(text, 10, 16)
		if err != nil || port == 0 {
			return hostPort{}, "", fmt.Errorf("origin %q: invalid port", raw)
		}
	}
	origin := (&url.URL{Scheme: "https", Host: net.JoinHostPort(host, strconv.FormatUint(port, 10))}).String()
	return hostPort{host: host, port: int32(port)}, origin, nil
}

func validHeader(header string) bool {
	if len(header) > 256 || !httpguts.ValidHeaderFieldName(header) {
		return false
	}
	switch header {
	case "host", "connection", "content-length", "transfer-encoding", "te", "trailer", "upgrade", "keep-alive", "proxy-authorization", "proxy-authenticate", "cookie":
		return false
	}
	return true
}

func validPathPrefix(prefix string) bool {
	const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"
	if len(prefix) > 1024 || !strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "//") || strings.ContainsFunc(prefix, func(r rune) bool { return !strings.ContainsRune(characters, r) }) {
		return false
	}
	for segment := range strings.SplitSeq(prefix, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// validURI accepts ate-secret://<provider>/<path> with at least two path
// segments, as Substrate requires, and refuses the Kubernetes Secret provider.
func validURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "ate-secret" || u.Opaque != "" {
		return fmt.Errorf("credential URI %q: expected ate-secret://<provider>/<path>", raw)
	}
	if u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("credential URI %q: no user information, query or fragment", raw)
	}
	if u.Host != u.Hostname() || len(validation.IsDNS1123Subdomain(u.Host)) != 0 {
		return fmt.Errorf("credential URI %q: the provider must be a lowercase DNS name without a port", raw)
	}
	if u.Host == secretAuthority {
		return fmt.Errorf("credential URI %q: a Kubernetes Secret belongs in an EgressPolicy's secretKeyRef, not in a binding of every actor", raw)
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if u.EscapedPath() != u.Path || !strings.HasPrefix(u.Path, "/") || len(parts) < 2 || slices.Contains(parts, "") {
		return fmt.Errorf("credential URI %q: at least two nonempty path segments without percent encoding", raw)
	}
	return nil
}
