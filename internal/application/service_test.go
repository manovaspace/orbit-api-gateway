package application

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/manovaspace/orbit-api-gateway/internal/domain"
)

func TestRequestOTPReportsTheIdentifierBudget(t *testing.T) {
	svc, auth, limiter := testService(t, nil)

	receipt, err := svc.RequestOTP(context.Background(), domain.OTPRequest{
		Identifier:    "Person@Example.com",
		Channel:       "email",
		Email:         "legacy@example.com",
		CorrelationID: "c-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ExpiresAt != "2026-08-30T23:00:00Z" {
		t.Fatalf("expires_at = %q", receipt.ExpiresAt)
	}
	if receipt.IdentifierLimit == nil || receipt.IdentifierLimit.Limit != 5 || receipt.IdentifierLimit.Remaining != 4 {
		t.Fatalf("identifier limit = %+v", receipt.IdentifierLimit)
	}
	if len(limiter.keys) != 1 || limiter.keys[0] != domain.IdentifierKey("Person@Example.com") {
		t.Fatalf("limiter keys = %v", limiter.keys)
	}
	if got := limiter.policies[0]; got != domain.OTPRequestIdentifierPolicy() {
		t.Fatalf("policy = %+v", got)
	}
	if len(auth.requestSeen) != 1 {
		t.Fatalf("upstream calls = %d", len(auth.requestSeen))
	}
	seen := auth.requestSeen[0]
	if seen.Identifier != "Person@Example.com" || seen.Channel != "email" ||
		seen.Email != "legacy@example.com" || seen.CorrelationID != "c-1" {
		t.Fatalf("upstream request = %+v", seen)
	}
}

func TestRequestOTPFallsBackToEmail(t *testing.T) {
	svc, _, limiter := testService(t, nil)

	if _, err := svc.RequestOTP(context.Background(), domain.OTPRequest{Email: "legacy@example.com"}); err != nil {
		t.Fatal(err)
	}
	if len(limiter.keys) != 1 || limiter.keys[0] != domain.IdentifierKey("legacy@example.com") {
		t.Fatalf("limiter keys = %v", limiter.keys)
	}
}

func TestRequestOTPWithoutIdentifierSkipsTheIdentifierBucket(t *testing.T) {
	svc, _, limiter := testService(t, nil)

	receipt, err := svc.RequestOTP(context.Background(), domain.OTPRequest{Channel: "email"})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.IdentifierLimit != nil {
		t.Fatalf("identifier limit = %+v, want none", receipt.IdentifierLimit)
	}
	if len(limiter.keys) != 0 {
		t.Fatalf("limiter was called with %v", limiter.keys)
	}
}

func TestRequestOTPStopsBeforeUpstreamWhenTheIdentifierIsLimited(t *testing.T) {
	svc, auth, limiter := testService(t, nil)
	limiter.decision = domain.Decision{Allowed: false, Limit: 3, Remaining: 0}

	_, err := svc.RequestOTP(context.Background(), domain.OTPRequest{Identifier: "person@example.com"})
	var limit *domain.LimitError
	if !errors.As(err, &limit) || limit.Unavailable {
		t.Fatalf("err = %v, want a denial", err)
	}
	if limit.Decision.Limit != 3 {
		t.Fatalf("decision = %+v", limit.Decision)
	}
	if len(auth.requestSeen) != 0 {
		t.Fatalf("upstream was called %d times", len(auth.requestSeen))
	}
}

func TestRequestOTPReportsAnUnavailableLimiter(t *testing.T) {
	svc, auth, limiter := testService(t, nil)
	limiter.err = errors.New("redis down")

	_, err := svc.RequestOTP(context.Background(), domain.OTPRequest{Identifier: "person@example.com"})
	var limit *domain.LimitError
	if !errors.As(err, &limit) || !limit.Unavailable {
		t.Fatalf("err = %v, want an unavailable limiter", err)
	}
	if len(auth.requestSeen) != 0 {
		t.Fatalf("upstream was called %d times", len(auth.requestSeen))
	}
}

func TestRequestOTPPassesUpstreamFailuresThrough(t *testing.T) {
	svc, _, _ := testService(t, func(_ *Deps, auth *fakeAuth, _ *fakeLimiter) {
		auth.requestOTP = func(domain.OTPRequest) (string, error) {
			return "", domain.NewError(domain.KindInvalidArgument, "bad identifier")
		}
	})

	_, err := svc.RequestOTP(context.Background(), domain.OTPRequest{Identifier: "x"})
	failure, ok := domain.AsError(err)
	if !ok || failure.Kind != domain.KindInvalidArgument || failure.Message != "bad identifier" {
		t.Fatalf("err = %v", err)
	}
}

func TestLoginIdentifierPrecedence(t *testing.T) {
	tests := []struct {
		name string
		in   domain.PasswordLogin
		want string
	}{
		{"identifier wins", domain.PasswordLogin{Identifier: "+989121234567", Email: "user@example.com", Password: "p"}, "+989121234567"},
		{"email is the fallback", domain.PasswordLogin{Email: "user@example.com", Password: "p"}, "user@example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc, auth, _ := testService(t, nil)
			if _, err := svc.Login(context.Background(), tc.in); err != nil {
				t.Fatal(err)
			}
			if len(auth.loginSeen) != 1 {
				t.Fatalf("upstream calls = %d", len(auth.loginSeen))
			}
			if got := auth.loginSeen[0]; got.Identifier != tc.want || got.Password != "p" {
				t.Fatalf("upstream request = %+v, want identifier %q", got, tc.want)
			}
		})
	}
}

func TestVerifyRefreshAndValidateForwardToThePort(t *testing.T) {
	svc, auth, _ := testService(t, nil)
	ctx := context.Background()

	if _, err := svc.VerifyOTP(ctx, domain.OTPVerification{Identifier: "p", Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	if len(auth.verifySeen) != 1 || auth.verifySeen[0].Code != "123456" {
		t.Fatalf("verify calls = %+v", auth.verifySeen)
	}
	if _, err := svc.RefreshToken(ctx, "refresh-token"); err != nil {
		t.Fatal(err)
	}
	if len(auth.refreshSeen) != 1 || auth.refreshSeen[0] != "refresh-token" {
		t.Fatalf("refresh calls = %+v", auth.refreshSeen)
	}
	if err := svc.RevokeRefreshToken(ctx, "refresh-token"); err != nil {
		t.Fatal(err)
	}
	if len(auth.revokeSeen) != 1 || auth.revokeSeen[0] != "refresh-token" {
		t.Fatalf("revoke calls = %+v", auth.revokeSeen)
	}
	identity, err := svc.ValidateAPIToken(ctx, "oat_x")
	if err != nil {
		t.Fatal(err)
	}
	if identity.UserID != "user" {
		t.Fatalf("identity = %+v", identity)
	}
}

func TestCheckClassLimitUsesThePolicyForItsClass(t *testing.T) {
	svc, _, limiter := testService(t, nil)

	decision, err := svc.CheckClassLimit(context.Background(), domain.ClassAuthPassword, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if decision.Limit != 5 {
		t.Fatalf("decision = %+v", decision)
	}
	if len(limiter.keys) != 1 || limiter.keys[0] != "rl:auth_password:203.0.113.9" {
		t.Fatalf("limiter keys = %v", limiter.keys)
	}
	if want := domain.PolicyFor(domain.ClassAuthPassword); limiter.policies[0] != want {
		t.Fatalf("policy = %+v, want %+v", limiter.policies[0], want)
	}
}

func TestCheckClassLimitOnAnUnpolicedClassKeepsTheZeroPolicy(t *testing.T) {
	svc, _, limiter := testService(t, nil)

	if _, err := svc.CheckClassLimit(context.Background(), "unpoliced_class", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if got := limiter.policies[0]; got != (domain.Policy{}) {
		t.Fatalf("policy = %+v, want the zero policy", got)
	}
}

func TestCheckClassLimitReportsDenialAndUnavailability(t *testing.T) {
	svc, _, limiter := testService(t, nil)
	limiter.decision = domain.Decision{Allowed: false, RetryAfter: 7 * time.Second}

	_, err := svc.CheckClassLimit(context.Background(), domain.ClassAuthPassword, "127.0.0.1")
	var limit *domain.LimitError
	if !errors.As(err, &limit) || limit.Unavailable || limit.Decision.RetryAfter != 7*time.Second {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "rate limit exceeded") {
		t.Fatalf("message = %q", err.Error())
	}

	limiter.err = errors.New("redis down")
	_, err = svc.CheckClassLimit(context.Background(), domain.ClassAuthPassword, "127.0.0.1")
	if !errors.As(err, &limit) || !limit.Unavailable {
		t.Fatalf("err = %v", err)
	}
}

func TestAssetsAreServedThroughThePort(t *testing.T) {
	svc, _, _ := testService(t, nil)

	if body, err := svc.OpenAPISpec(); err != nil || string(body) != "openapi: 3.1.0\n" {
		t.Fatalf("spec = %q, %v", body, err)
	}
	if body, err := svc.Manifest(); err != nil || string(body) != "{}\n" {
		t.Fatalf("manifest = %q, %v", body, err)
	}
}

func TestListFlagsForwardsToThePort(t *testing.T) {
	want := domain.FlagSet{
		Version: "2026-11-03T10:00:00Z",
		Flags:   []domain.FeatureFlag{{Name: "beta", Enabled: true, Description: "Beta access"}},
	}
	svc, _, _ := testService(t, func(deps *Deps, _ *fakeAuth, _ *fakeLimiter) {
		deps.Flags = fakeFlags{set: want}
	})

	got, err := svc.ListFlags(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != want.Version || len(got.Flags) != 1 || got.Flags[0] != want.Flags[0] {
		t.Fatalf("ListFlags = %+v, want %+v", got, want)
	}
}

func TestServiceReportsMissingPorts(t *testing.T) {
	svc := NewService(Deps{})
	if svc.HasAuth() || svc.HasLimiter() {
		t.Fatal("empty deps reported a wired port")
	}
}
