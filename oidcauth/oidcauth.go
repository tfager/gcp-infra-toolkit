// Package oidcauth admits only one Google service account to a route. A Cloud
// Run service that allows public invocation authenticates its internal routes
// itself: each request must carry a Google-signed OIDC ID token for the
// expected audience, issued to the expected service account.
package oidcauth

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"google.golang.org/api/idtoken"
)

// googleIssuers are the issuers Google uses for service account ID tokens.
var googleIssuers = []string{"https://accounts.google.com", "accounts.google.com"}

// Validator checks a token's signature, expiry and audience. idtoken.Validate
// is the production implementation; tests substitute their own.
type Validator func(ctx context.Context, token, audience string) (*idtoken.Payload, error)

// Policy names the one caller a route admits.
type Policy struct {
	// Audience is the token audience the caller must request: the service
	// origin, such as https://app-prod-123.europe-north1.run.app.
	Audience string
	// ServiceAccount is the caller's service account email.
	ServiceAccount string
}

// AudienceFromURL returns the origin (scheme and host) of an HTTPS URL.
func AudienceFromURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", fmt.Errorf("%q is not an absolute HTTPS URL", raw)
	}
	return "https://" + parsed.Host, nil
}

// Require wraps next so it runs only for requests from the policy's caller.
// A missing or invalid token gets 401 and the wrong caller 403, with no detail
// in the response; the reason is logged without the token.
func Require(policy Policy, validate Validator, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, reason := policy.check(r, validate)
		if status != http.StatusOK {
			slog.Warn("internal request rejected", "path", r.URL.Path, "status", status, "reason", reason)
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, http.StatusText(status), status)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p Policy) check(r *http.Request, validate Validator) (int, string) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return http.StatusUnauthorized, "missing bearer token"
	}
	payload, err := validate(r.Context(), token, p.Audience)
	if err != nil {
		return http.StatusUnauthorized, "invalid token: " + safeReason(err, token)
	}
	if !slices.Contains(googleIssuers, payload.Issuer) {
		return http.StatusUnauthorized, fmt.Sprintf("issuer %q is not Google", payload.Issuer)
	}
	email, _ := payload.Claims["email"].(string)
	verified, _ := payload.Claims["email_verified"].(bool)
	if !verified || email != p.ServiceAccount {
		return http.StatusForbidden, fmt.Sprintf("caller %q is not %q", email, p.ServiceAccount)
	}
	return http.StatusOK, ""
}

// safeReason keeps the token itself out of logged errors.
func safeReason(err error, token string) string {
	return strings.ReplaceAll(err.Error(), token, "[REDACTED]")
}
