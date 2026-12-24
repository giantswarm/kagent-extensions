// Package e2e proves the binary's authenticator and authorizer against a
// running kagent installation: it swaps the controller's image for the
// binary's, mounts its extensions configuration, and calls the controller
// API directly, past any edge, as end users, ServiceAccounts and the session reader.
package e2e

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	apiv1 "github.com/kagent-dev/kagent/go/api/gen/kagent/api/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/ptr"

	configv1 "github.com/giantswarm/kagent-extensions/internal/config/gen/kagent/extensions/config/v1"
)

const (
	testIssuer             = "https://e2e-issuer.kagent-extensions.test"
	testAudience           = "e2e-portal"
	serviceAccountAudience = "kagent"

	boundUser   = "e2e@example.com"
	unboundUser = "e2e-stranger@example.com"
	boundGroup  = "e2e-authorization-team"
	// creatorUser starts Sessions on the Agent of agentEnv and is granted no
	// delete of sessions anywhere.
	creatorUser = "e2e-creator@example.com"

	listerAccount   = "e2e-lister"
	strangerAccount = "e2e-stranger"
	readerAccount   = "e2e-reader"
	// deleterAccount is an allowed ServiceAccount bound to a cluster-wide delete of
	// sessions, and to nothing else.
	deleterAccount = "e2e-session-deleter"

	// absentAgent is an Agent nobody created. A call refused on it is refused
	// by authorization; one admitted fails later, on the missing Agent.
	absentAgent = "e2e-absent"

	verbCreate = "create"
	verbGet    = "get"
	verbList   = "list"
	verbDelete = "delete"
	keysName   = "keys"
)

// TestAuthorization runs the controller as the binary and proves, over the
// controller's own port:
//   - a bearer is the only identity: identity headers alone are refused, and
//     beside an unbound end user's token they change nothing;
//   - an end user's token is verified against the configured issuer and one of
//     its audiences, and Kubernetes RBAC on the end user and the token's groups
//     decides what the end user sees and starts;
//   - a ServiceAccount is admitted only with a token for the controller's
//     audience and only when it is allowlisted, and is reviewed under its own
//     name;
//   - the session reader may get a Session by ID and nothing else;
//   - a Session another caller created is deleted only by a caller RBAC
//     grants a cluster-wide delete of sessions: a ServiceAccount granted the
//     cluster-wide list alone, and another end user, are answered as if it did
//     not exist, and an end user deletes their own with no grant. This needs a
//     ready Agent (agentEnv).
//
// It rolls the controller twice, so it stays sequential.
func TestAuthorization(t *testing.T) {
	env := newEnvironment(t)
	signer := newSigner(t)
	keysURL := env.serveKeys(t, signer.keySet(t))
	env.grantFixtures(t)
	env.runBinary(t, &configv1.ExtensionsConfig{
		OidcIssuers: []*configv1.OIDCIssuer{{
			Issuer: testIssuer, Audiences: []string{"e2e-ui", testAudience}, JwksUrl: keysURL,
		}},
		AllowedServiceAccounts: []string{env.namespace + "/" + listerAccount, env.namespace + "/" + deleterAccount},
		SessionReader:          env.namespace + "/" + readerAccount,
		ServiceAccountAudience: new(serviceAccountAudience),
		ChartRelease:           forkRelease(t),
	})
	conn := env.controllerConn(t)
	harnesses := apiv1.NewHarnessServiceClient(conn)
	sessions := apiv1.NewSessionServiceClient(conn)
	agent := &apiv1.ResourceReference{Namespace: env.tenant, Name: absentAgent}

	roster := func(t require.TestingT, ctx context.Context) []string {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		response, err := harnesses.ListHarnesses(ctx, &apiv1.ListHarnessesRequest{Namespace: env.namespace})
		require.NoError(t, err, "an empty roster is an answer, not a refusal")
		var names []string
		for _, harness := range response.GetHarnesses() {
			names = append(names, harness.GetRef().GetName())
		}
		return names
	}
	createSession := func(ctx context.Context) codes.Code {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		_, err := sessions.CreateSession(ctx, &apiv1.CreateSessionRequest{Agent: agent, RequestId: uuid.NewString()})
		return status.Code(err)
	}
	endUser := func(email string, groups ...string) context.Context {
		claims := signer.endUserClaims(email, groups...)
		return withBearer(t.Context(), signer.sign(t, claims))
	}

	t.Run("identity headers alone are refused", func(t *testing.T) {
		ctx := metadata.AppendToOutgoingContext(t.Context(), "x-user-id", boundUser, "x-user-groups", "system:masters", "x-agent-name", "kagent/any")
		_, err := harnesses.ListHarnesses(ctx, &apiv1.ListHarnessesRequest{Namespace: env.namespace})
		require.Equal(t, codes.Unauthenticated, status.Code(err), "ListHarnesses() error = %v", err)
	})

	t.Run("an end user bound through their user", func(t *testing.T) {
		ctx := endUser(boundUser)
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			assert.NotEmpty(c, roster(c, ctx))
		}, time.Minute, time.Second, "the RoleBinding did not take effect")
		code := createSession(ctx)
		require.NotContains(t, []codes.Code{codes.PermissionDenied, codes.Unauthenticated}, code, "CreateSession() on %s is admitted and fails on the missing Agent, got %s", absentAgent, code)
	})

	t.Run("an end user bound nowhere", func(t *testing.T) {
		ctx := endUser(unboundUser)
		require.Empty(t, roster(t, ctx))
		require.Equal(t, codes.PermissionDenied, createSession(ctx))

		// Headers that name the bound end user beside the token change nothing.
		forged := metadata.AppendToOutgoingContext(ctx, "x-user-id", boundUser, "x-user-groups", boundGroup, "x-agent-name", "kagent/any")
		require.Empty(t, roster(t, forged))
		require.Equal(t, codes.PermissionDenied, createSession(forged))
	})

	t.Run("an end user bound through a group of their token", func(t *testing.T) {
		require.NotEmpty(t, roster(t, endUser(unboundUser, boundGroup)))
		require.Empty(t, roster(t, endUser(unboundUser, "another-team")), "another group admits nothing")

		masters := endUser(unboundUser, "system:masters")
		require.Empty(t, roster(t, masters), "a reserved group admits nothing")
		require.Equal(t, codes.PermissionDenied, createSession(masters))
	})

	t.Run("a token the issuer did not issue for a configured audience is refused", func(t *testing.T) {
		otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		for name, token := range map[string]string{
			"another audience": signer.sign(t, with(signer.endUserClaims(boundUser), "aud", "another-client")),
			"another issuer":   signer.sign(t, with(signer.endUserClaims(boundUser), "iss", "https://evil.example.com")),
			"another key":      (&tokenSigner{key: otherKey, kid: signer.kid}).sign(t, signer.endUserClaims(boundUser)),
			"expired":          signer.sign(t, with(signer.endUserClaims(boundUser), "exp", time.Now().Add(-time.Hour).Unix())),
			"unsigned":         unsigned(t, signer.endUserClaims(boundUser)),
		} {
			_, err := harnesses.ListHarnesses(withBearer(t.Context(), token), &apiv1.ListHarnessesRequest{Namespace: env.namespace})
			require.Equal(t, codes.Unauthenticated, status.Code(err), "%s: ListHarnesses() error = %v", name, err)
		}
	})

	t.Run("a ServiceAccount", func(t *testing.T) {
		allCreators := func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			_, err := sessions.ListSessions(ctx, &apiv1.ListSessionsRequest{AllCreators: true})
			return err
		}
		require.NoError(t, allCreators(withBearer(t.Context(), env.serviceAccountToken(t, listerAccount, serviceAccountAudience))))
		require.Equal(t, codes.Unauthenticated, status.Code(allCreators(withBearer(t.Context(), env.serviceAccountToken(t, listerAccount, "another-audience")))), "a token for another audience")
		require.Equal(t, codes.Unauthenticated, status.Code(allCreators(withBearer(t.Context(), env.serviceAccountToken(t, strangerAccount, serviceAccountAudience)))), "a ServiceAccount off the allowlist")
		require.Equal(t, codes.PermissionDenied, status.Code(allCreators(endUser(boundUser))), "an end user without the cluster-wide list")
	})

	t.Run("the session reader", func(t *testing.T) {
		ctx := withBearer(t.Context(), env.serviceAccountToken(t, readerAccount, serviceAccountAudience))
		_, err := sessions.GetSession(ctx, &apiv1.GetSessionRequest{SessionId: uuid.NewString()})
		require.Equal(t, codes.NotFound, status.Code(err), "GetSession() of an unknown Session is admitted and not found, got %v", err)
		_, err = sessions.ListSessions(ctx, &apiv1.ListSessionsRequest{})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "ListSessions() error = %v", err)
		_, err = harnesses.ListHarnesses(ctx, &apiv1.ListHarnessesRequest{Namespace: env.namespace})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "ListHarnesses() error = %v", err)
	})

	t.Run("the delete of another creator's Session", func(t *testing.T) {
		if env.agent == nil {
			t.Skip(agentEnv + " is not set: there is no Agent to start Sessions on")
		}
		creator := endUser(creatorUser)
		asServiceAccount := func(account string) context.Context {
			return withBearer(t.Context(), env.serviceAccountToken(t, account, serviceAccountAudience))
		}
		// exists answers GetSession of id as its creator.
		exists := func(id string) codes.Code {
			ctx, cancel := context.WithTimeout(creator, time.Minute)
			defer cancel()
			_, err := sessions.GetSession(ctx, &apiv1.GetSessionRequest{SessionId: id})
			return status.Code(err)
		}
		// Every Session of this run carries the run's marker as its name.
		// The cleanup is registered before the first create, so it also
		// removes a Session reserved by a create that did not complete.
		marker := env.tenant
		env.deleteSessionsAtEnd(t, sessions, signer, creatorUser, marker)
		erased := env.startSession(t, sessions, signer, creatorUser, marker)
		listed := env.startSession(t, sessions, signer, creatorUser, marker)
		owned := env.startSession(t, sessions, signer, creatorUser, marker)

		t.Run("a ServiceAccount granted a cluster-wide delete deletes it", func(t *testing.T) {
			require.NoError(t, deleteSession(asServiceAccount(deleterAccount), sessions, erased))
			require.Equal(t, codes.NotFound, exists(erased), "the Session outlived its delete")
		})

		t.Run("a ServiceAccount granted a cluster-wide list only is refused", func(t *testing.T) {
			ctx := asServiceAccount(listerAccount)
			// The grant is in effect: the ServiceAccount lists the Session.
			require.Contains(t, allCreatorsSessions(t, ctx, sessions, env.agent), listed, "the all-creators list lacks the Session")
			err := deleteSession(ctx, sessions, listed)
			requireSameAsMissing(t, ctx, sessions, err)
			require.Equal(t, codes.OK, exists(listed), "the refused delete removed the Session")
		})

		t.Run("an end user deletes only their own", func(t *testing.T) {
			ctx := endUser(unboundUser)
			err := deleteSession(ctx, sessions, owned)
			requireSameAsMissing(t, ctx, sessions, err)
			require.Equal(t, codes.OK, exists(owned), "the refused delete removed the Session")
			require.NoError(t, deleteSession(creator, sessions, owned))
			require.Equal(t, codes.NotFound, exists(owned), "the Session outlived its delete")
		})
	})
}

// requireSameAsMissing requires refusal, the answer to a delete of another
// creator's Session, to be the answer to a delete of a Session that does not
// exist: a refusal does not tell the caller that the Session exists.
func requireSameAsMissing(t *testing.T, ctx context.Context, sessions apiv1.SessionServiceClient, refusal error) {
	t.Helper()
	require.Equal(t, codes.NotFound, status.Code(refusal), "DeleteSession() error = %v", refusal)
	missing := deleteSession(ctx, sessions, uuid.NewString())
	require.Equal(t, status.Convert(missing).Message(), status.Convert(refusal).Message())
	require.Equal(t, codes.NotFound, status.Code(missing), "DeleteSession() error = %v", missing)
}

// startSession starts a Session named marker on the Agent of agentEnv as the
// end user email. deleteSessionsAtEnd removes it.
func (e *environment) startSession(t *testing.T, sessions apiv1.SessionServiceClient, signer *tokenSigner, email, marker string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(withBearer(t.Context(), signer.sign(t, signer.endUserClaims(email))), 4*time.Minute)
	defer cancel()
	request := &apiv1.CreateSessionRequest{Agent: e.agent, RequestId: uuid.NewString(), Name: marker}
	var created *apiv1.CreateSessionResponse
	err := wait.PollUntilContextTimeout(ctx, time.Second, 2*time.Minute, true, func(ctx context.Context) (bool, error) {
		var err error
		created, err = sessions.CreateSession(ctx, request)
		// FailedPrecondition: the Agent has no ready revision yet.
		// Unavailable: the Session's runtime did not converge yet.
		if code := status.Code(err); code == codes.FailedPrecondition || code == codes.Unavailable {
			return false, nil
		}
		return err == nil, err
	})
	require.NoError(t, err, "CreateSession() on %s/%s", e.agent.GetNamespace(), e.agent.GetName())
	return created.GetSession().GetId()
}

// deleteSessionsAtEnd deletes, when the test ends, every Session of the
// end user email on the Agent of agentEnv that is named marker: a Session the
// test deleted already is not listed, and one whose create did not complete
// is.
func (e *environment) deleteSessionsAtEnd(t *testing.T, sessions apiv1.SessionServiceClient, signer *tokenSigner, email, marker string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(withBearer(context.Background(), signer.sign(t, signer.endUserClaims(email))), 5*time.Minute)
		defer cancel()
		page := &apiv1.PageRequest{}
		var ids []string
		for {
			response, err := sessions.ListSessions(ctx, &apiv1.ListSessionsRequest{Agent: e.agent, Page: page})
			if err != nil {
				t.Errorf("list the Sessions of %s to delete them: %v", email, err)
				return
			}
			for _, session := range response.GetSessions() {
				if session.GetName() == marker {
					ids = append(ids, session.GetId())
				}
			}
			next := response.GetPage().GetNextPageToken()
			if next == "" {
				break
			}
			page = &apiv1.PageRequest{PageToken: next}
		}
		for _, id := range ids {
			if err := deleteSession(ctx, sessions, id); err != nil && status.Code(err) != codes.NotFound {
				t.Errorf("delete Session %s: %v", id, err)
			}
		}
	})
}

// deleteSession deletes the Session id once no lifecycle work owns it: it
// retries FailedPrecondition (a start or a suspend in flight) and Aborted (a
// concurrent change) for up to a minute and returns any other answer.
func deleteSession(ctx context.Context, sessions apiv1.SessionServiceClient, id string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		_, err := sessions.DeleteSession(ctx, &apiv1.DeleteSessionRequest{SessionId: id})
		if code := status.Code(err); code != codes.FailedPrecondition && code != codes.Aborted {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w while lifecycle work owned the Session: %w", ctx.Err(), err)
		case <-time.After(time.Second):
		}
	}
}

// allCreatorsSessions is the IDs of every creator's Sessions on agent.
func allCreatorsSessions(t *testing.T, ctx context.Context, sessions apiv1.SessionServiceClient, agent *apiv1.ResourceReference) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var ids []string
	page := &apiv1.PageRequest{}
	for {
		response, err := sessions.ListSessions(ctx, &apiv1.ListSessionsRequest{AllCreators: true, Agent: agent, Page: page})
		require.NoError(t, err)
		for _, session := range response.GetSessions() {
			ids = append(ids, session.GetId())
		}
		next := response.GetPage().GetNextPageToken()
		if next == "" {
			return ids
		}
		page = &apiv1.PageRequest{PageToken: next}
	}
}

func withBearer(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

func with(claims jwt.MapClaims, key string, value any) jwt.MapClaims {
	claims[key] = value
	return claims
}

// tokenSigner signs end users' tokens with a key the controller fetches from the
// in-cluster key set.
type tokenSigner struct {
	key *rsa.PrivateKey
	kid string
}

func newSigner(t *testing.T) *tokenSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return &tokenSigner{key: key, kid: "e2e-" + uuid.NewString()[:8]}
}

func (s *tokenSigner) keySet(t *testing.T) string {
	t.Helper()
	keys, err := json.Marshal(map[string]any{keysName: []map[string]any{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": s.kid,
		"n": base64.RawURLEncoding.EncodeToString(s.key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(s.key.E)).Bytes()),
	}}})
	require.NoError(t, err)
	return string(keys)
}

func (s *tokenSigner) endUserClaims(email string, groups ...string) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": testIssuer, "sub": "e2e-" + email, "aud": testAudience,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"email": email, "email_verified": true, "groups": slices.Clone(groups),
	}
}

func (s *tokenSigner) sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.kid
	signed, err := token.SignedString(s.key)
	require.NoError(t, err)
	return signed
}

func unsigned(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	return signed
}

// serviceAccountToken is a projected token of the ServiceAccount for audience.
func (e *environment) serviceAccountToken(t *testing.T, serviceAccount, audience string) string {
	t.Helper()
	request, err := e.clientset.CoreV1().ServiceAccounts(e.namespace).CreateToken(t.Context(), serviceAccount, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: ptr.To[int64](600)},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	return request.Status.Token
}

// grantFixtures creates what the binary and the callers need, and removes it
// after: the controller may review tokens and access, list Namespaces; the
// bound end user and group may list the Harnesses of the controller's namespace
// and start Sessions in a tenant namespace of the test's own, where no binding
// of the installation applies; the ServiceAccount may list every creator's Sessions;
// the session reader may get a Session; the deleter may delete every
// creator's Sessions; the creator may start Sessions on the Agent of agentEnv.
func (e *environment) grantFixtures(t *testing.T) {
	t.Helper()
	sessionsResource := "sessions"
	callers := []rbacv1.Subject{
		{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: boundUser},
		{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: boundGroup},
	}
	objects := []client{
		serviceAccount(listerAccount), serviceAccount(strangerAccount), serviceAccount(readerAccount),
		clusterRole("e2e-extensions-controller",
			rbacv1.PolicyRule{APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"tokenreviews"}, Verbs: []string{verbCreate}},
			rbacv1.PolicyRule{APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"subjectaccessreviews"}, Verbs: []string{verbCreate}},
			rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{verbList}},
		),
		clusterRoleBinding("e2e-extensions-controller", rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: e.controllerServiceAccount, Namespace: e.namespace}),
		role("e2e-extensions-caller", e.namespace,
			rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{"harnesses"}, Verbs: []string{verbGet, verbList}},
		),
		roleBinding("e2e-extensions-caller", e.namespace, callers...),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: e.tenant}},
		role("e2e-extensions-caller", e.tenant,
			rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{"agents"}, Verbs: []string{verbGet}},
			rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{sessionsResource}, Verbs: []string{verbCreate}},
		),
		roleBinding("e2e-extensions-caller", e.tenant, callers...),
		clusterRole("e2e-extensions-lister", rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{sessionsResource}, Verbs: []string{verbList}}),
		clusterRoleBinding("e2e-extensions-lister", rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: listerAccount, Namespace: e.namespace}),
		clusterRole("e2e-extensions-reader", rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{sessionsResource}, Verbs: []string{verbGet}}),
		clusterRoleBinding("e2e-extensions-reader", rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: readerAccount, Namespace: e.namespace}),
		serviceAccount(deleterAccount),
		clusterRole("e2e-extensions-deleter", rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{sessionsResource}, Verbs: []string{verbDelete}}),
		clusterRoleBinding("e2e-extensions-deleter", rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: deleterAccount, Namespace: e.namespace}),
	}
	if e.agent != nil {
		objects = append(objects,
			role("e2e-extensions-creator", e.agent.GetNamespace(),
				rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{"agents"}, Verbs: []string{verbGet}},
				rbacv1.PolicyRule{APIGroups: []string{kagentGroup}, Resources: []string{sessionsResource}, Verbs: []string{verbCreate}},
			),
			roleBinding("e2e-extensions-creator", e.agent.GetNamespace(), rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: creatorUser}),
		)
	}
	for _, object := range objects {
		e.create(t, object)
	}
}

// serveKeys serves keySet from a pod in the cluster and returns its URL. The
// URL names the pod's IP, not a Service, so the suite does not depend on
// kube-proxy programming a Service it has just created.
func (e *environment) serveKeys(t *testing.T, keySet string) string {
	t.Helper()
	e.create(t, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: issuerName, Namespace: e.namespace}, Data: map[string]string{keysName: keySet}})
	e.create(t, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: issuerName, Namespace: e.namespace},
		Spec: corev1.PodSpec{
			// httpd does not stop on SIGTERM; the next run reuses the name.
			TerminationGracePeriodSeconds: ptr.To[int64](1),
			SecurityContext:               &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(true), RunAsUser: ptr.To[int64](65534), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
			Containers: []corev1.Container{{
				Name: "httpd", Image: issuerImage(), Command: []string{"httpd", "-f", "-v", "-p", "8080", "-h", "/www"},
				Ports:        []corev1.ContainerPort{{ContainerPort: 8080}},
				VolumeMounts: []corev1.VolumeMount{{Name: keysName, MountPath: "/www"}},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr.To(false), ReadOnlyRootFilesystem: ptr.To(true),
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
			Volumes: []corev1.Volume{{Name: keysName, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: issuerName}}}}},
		},
	})
	return fmt.Sprintf("http://%s/keys", net.JoinHostPort(e.waitForPodReady(t, issuerName), "8080"))
}
