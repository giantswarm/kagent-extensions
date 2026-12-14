package authn

import (
	"slices"

	"github.com/kagent-dev/kagent/go/core/pkg/auth"
)

// Session is a call whose bearer the authenticator verified: a person's token
// of a configured issuer, or the ServiceAccount token of an admitted machine
// caller. It carries the subject the call is reviewed as, decided from the
// same token, so the authorizer never maps an identity itself.
type Session struct {
	principal      auth.Principal
	reviewedUser   string
	reviewedGroups []string
	// unreviewable is why the caller maps to no subject: a person whose user
	// or group lands in the reserved system: space.
	unreviewable error
}

var _ auth.Session = (*Session)(nil)

// Principal is the caller as the controller keys its records on it: a
// person's user ID as the token's claim names it, unprefixed; a machine's
// user name as the API server names it. The ID is not encoded with
// auth.PrincipalID, so the records a 1.x controller stored under the same
// user ID stay the caller's.
func (s *Session) Principal() auth.Principal { return s.principal }

// ReviewedAs is the user and groups a SubjectAccessReview names for the call:
// the subject the API server authenticates from the same token. It is an
// error for a caller that maps to no subject, which is permitted nothing a
// review decides.
func (s *Session) ReviewedAs() (user string, groups []string, err error) {
	if s.unreviewable != nil {
		return "", nil, s.unreviewable
	}
	return s.reviewedUser, slices.Clone(s.reviewedGroups), nil
}

// ReaderPrincipal is the session reader's principal. auth.SessionReaderSession
// carries a Principal only, so the user name and groups the API server
// authenticated travel in its claims, under the names of a TokenReview's
// UserInfo.
func ReaderPrincipal(user string, groups []string) auth.Principal {
	return auth.Principal{ID: user, Claims: map[string]any{"username": user, "groups": slices.Clone(groups)}}
}

// ReaderSubject is the user and groups ReaderPrincipal recorded.
func ReaderSubject(principal auth.Principal) (user string, groups []string) {
	user, _ = principal.Claims["username"].(string)
	groups, _ = principal.Claims["groups"].([]string)
	return user, slices.Clone(groups)
}
