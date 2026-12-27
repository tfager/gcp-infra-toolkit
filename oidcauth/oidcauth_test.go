package oidcauth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/api/idtoken"
)

const (
	audience   = "https://timbot-test-timbot-438114588412.europe-north1.run.app"
	dispatcher = "timbot-test-dispatcher@common-test-514113.iam.gserviceaccount.com"
)

var policy = Policy{Audience: audience, ServiceAccount: dispatcher}

// fakeValidator accepts tokens named in payloads and checks the audience the
// way idtoken.Validate does.
func fakeValidator(payloads map[string]*idtoken.Payload) Validator {
	return func(_ context.Context, token, wantAudience string) (*idtoken.Payload, error) {
		if token == "expired" {
			return nil, errors.New("idtoken: token expired")
		}
		payload, found := payloads[token]
		if !found {
			return nil, errors.New("idtoken: invalid token " + token)
		}
		if payload.Audience != wantAudience {
			return nil, errors.New("idtoken: audience provided does not match aud claim in the JWT")
		}
		return payload, nil
	}
}

func payload(audience, issuer, email string, verified bool) *idtoken.Payload {
	return &idtoken.Payload{
		Issuer: issuer, Audience: audience,
		Claims: map[string]any{"email": email, "email_verified": verified},
	}
}

func TestRequire(t *testing.T) {
	validate := fakeValidator(map[string]*idtoken.Payload{
		"dispatcher":     payload(audience, "https://accounts.google.com", dispatcher, true),
		"dispatcher-old": payload(audience, "accounts.google.com", dispatcher, true),
		"runtime": payload(audience, "https://accounts.google.com",
			"timbot-test-runtime@common-test-514113.iam.gserviceaccount.com", true),
		"unverified":     payload(audience, "https://accounts.google.com", dispatcher, false),
		"other-issuer":   payload(audience, "https://issuer.example", dispatcher, true),
		"other-audience": payload("https://other.example", "https://accounts.google.com", dispatcher, true),
	})
	for _, tt := range []struct {
		name, authorization string
		want                int
	}{
		{"dispatcher", "Bearer dispatcher", http.StatusOK},
		{"legacy issuer form", "Bearer dispatcher-old", http.StatusOK},
		{"lower-case scheme", "bearer dispatcher", http.StatusOK},
		{"no header", "", http.StatusUnauthorized},
		{"basic auth", "Basic ZGlzcGF0Y2hlcjo=", http.StatusUnauthorized},
		{"empty bearer", "Bearer ", http.StatusUnauthorized},
		{"expired token", "Bearer expired", http.StatusUnauthorized},
		{"unknown token", "Bearer forged", http.StatusUnauthorized},
		{"token for another audience", "Bearer other-audience", http.StatusUnauthorized},
		{"non-Google issuer", "Bearer other-issuer", http.StatusUnauthorized},
		{"another service account", "Bearer runtime", http.StatusForbidden},
		{"unverified email", "Bearer unverified", http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			handler := Require(policy, validate, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodPost, "/internal/notify/dispatch", strings.NewReader("{}"))
			if tt.authorization != "" {
				req.Header.Set("Authorization", tt.authorization)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			if called != (tt.want == http.StatusOK) {
				t.Fatalf("handler called = %v", called)
			}
			if tt.want != http.StatusOK && strings.Contains(rec.Body.String(), dispatcher) {
				t.Errorf("rejection reveals the expected caller: %q", rec.Body.String())
			}
		})
	}
}

func TestRejectionLogNeverContainsToken(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	handler := Require(policy, fakeValidator(nil), http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodPost, "/internal/notify/dispatch", nil)
	req.Header.Set("Authorization", "Bearer eyJsecret.token.value")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if strings.Contains(logs.String(), "eyJsecret.token.value") {
		t.Fatalf("log contains the token: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "internal request rejected") {
		t.Fatalf("rejection not logged: %s", logs.String())
	}
}

func TestAudienceFromURL(t *testing.T) {
	got, err := AudienceFromURL("https://timbot-test-timbot-438114588412.europe-north1.run.app/webhook")
	if err != nil || got != audience {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"http://example.com/webhook", "/webhook", "https://", "::"} {
		if _, err := AudienceFromURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
