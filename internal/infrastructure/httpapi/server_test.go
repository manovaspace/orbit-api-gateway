package httpapi

import (
	"net/http"
	"testing"

	"github.com/manovaspace/orbit-api-gateway/internal/application"
	"github.com/manovaspace/orbit-api-gateway/internal/infrastructure/assets"
	"github.com/manovaspace/orbit-api-gateway/internal/infrastructure/clock"
	"github.com/manovaspace/orbit-api-gateway/internal/infrastructure/ids"
)

func TestUnmappedRoutes(t *testing.T) {
	env := newContractEnv(t, contractConfig{})

	for _, path := range []string{
		"/install",
		"/install.sh",
		"/unknown",
		"/install.py",
		"/api/v1/nonexistent",
		"/installer",
		"/install/more",
	} {
		t.Run("GET "+path, func(t *testing.T) {
			got := send(t, env.main, http.MethodGet, path, "", nil)
			if got.Status != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", got.Status)
			}
		})
	}
}

func TestServerTimeouts(t *testing.T) {
	srv := NewHealth()
	config := srv.app.Config()
	if config.ReadTimeout.Seconds() != 30 || config.WriteTimeout.Seconds() != 30 || config.IdleTimeout.Seconds() != 60 {
		t.Fatalf("timeouts = read %s write %s idle %s, want 30s/30s/60s",
			config.ReadTimeout, config.WriteTimeout, config.IdleTimeout)
	}
	if config.BodyLimit != 4<<20 {
		t.Fatalf("body limit = %d, want 4 MiB", config.BodyLimit)
	}
}

// TestAuthRoutesRequireTheUpstreamPort covers the wiring guard the old
// NewServer(auth, rl) had: without the auth port the auth routes are absent and
// every other surface still answers.
func TestAuthRoutesRequireTheUpstreamPort(t *testing.T) {
	svc := application.NewService(application.Deps{
		Clock:  clock.New(),
		Codes:  ids.New(),
		Assets: assets.New("openapi"),
	})
	base := serveOnLoopback(t, New(svc, Options{}))

	// Without the auth port the auth routes are absent.
	missing := send(t, base, http.MethodPost, "/api/v1/auth/login", `{}`, nil)
	if missing.Status != http.StatusNotFound {
		t.Fatalf("auth route without the port = %d, want 404", missing.Status)
	}
	present := send(t, base, http.MethodGet, "/healthz", "", nil)
	if present.Status != http.StatusOK {
		t.Fatalf("openapi status = %d, want 200", present.Status)
	}
	if present.RateLimit != "" {
		t.Fatalf("a service without a limiter wrote rate-limit headers: %q", present.RateLimit)
	}
}
