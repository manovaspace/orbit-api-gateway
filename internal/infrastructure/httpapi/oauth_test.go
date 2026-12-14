package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/manovaspace/orbit-api-gateway/internal/application"
	"github.com/manovaspace/orbit-api-gateway/internal/domain"
)

type stubOAuthService struct {
	lastResolveClientID string
	lastExchange        domain.OAuthTokenExchange
	lastRevokeToken     string
	lastRevokeConnOrg   string
	lastRevokeConnID    string
	exchangeErr         error
}

func (s *stubOAuthService) ResolveOAuthClient(_ context.Context, clientID, redirectURI string, scopes []string) (domain.OAuthClientMetadata, error) {
	s.lastResolveClientID = clientID
	if len(scopes) == 0 {
		scopes = []string{"mcp:read"}
	}
	return domain.OAuthClientMetadata{
		ClientID:     clientID,
		ClientName:   "ChatGPT",
		RedirectURIs: []string{redirectURI},
		Scopes:       scopes,
		IsPublic:     true,
		Source:       "predefined",
	}, nil
}

func (s *stubOAuthService) CreateOAuthAuthorizationCode(_ context.Context, in domain.OAuthCodeRequest, _ string) (domain.OAuthCodeResult, error) {
	return domain.OAuthCodeResult{
		Code:         "code-" + in.OrgID,
		ConnectionID: "conn-123",
		ClientName:   "ChatGPT",
		Scopes:       []string{"mcp:read"},
		ExpiresAt:    "2026-12-14T10:10:00Z",
	}, nil
}

func (s *stubOAuthService) ExchangeOAuthToken(_ context.Context, req domain.OAuthTokenExchange) (domain.OAuthTokenPair, error) {
	s.lastExchange = req
	if s.exchangeErr != nil {
		return domain.OAuthTokenPair{}, s.exchangeErr
	}
	return domain.OAuthTokenPair{
		AccessToken:  "jwt-access",
		RefreshToken: "ref-token",
		TokenType:    "Bearer",
		ExpiresIn:    900,
		Scope:        "mcp:read",
		Resource:     req.Resource,
	}, nil
}

func (s *stubOAuthService) RevokeOAuthToken(_ context.Context, token, _, _ string) error {
	s.lastRevokeToken = token
	return nil
}

func (s *stubOAuthService) ListOAuthConnections(_ context.Context, orgID, _ string, _ string) ([]domain.OAuthConnection, error) {
	return []domain.OAuthConnection{{
		ID:         "conn-123",
		UserID:     "user-1",
		OrgID:      orgID,
		ClientID:   "chatgpt-mcp",
		ClientName: "ChatGPT",
		Resource:   "https://mcp.falak.demo.manova.space/mcp",
		Scopes:     []string{"mcp:read"},
		CreatedAt:  "2026-12-14T10:00:00Z",
	}}, nil
}

func (s *stubOAuthService) RevokeOAuthConnection(_ context.Context, orgID, connectionID, _ string, _ string) error {
	s.lastRevokeConnOrg = orgID
	s.lastRevokeConnID = connectionID
	return nil
}

func TestOAuthGatewayRoutes(t *testing.T) {
	stub := &stubOAuthService{}
	svc := application.NewService(application.Deps{OAuth: stub})
	srv := New(svc, Options{
		JWTSecret:   "secret",
		OAuthIssuer: "https://auth.falak.demo.manova.space/",
	})
	base := serveOnLoopback(t, srv)

	// RFC 8414 Metadata discovery
	meta := send(t, base, http.MethodGet, "/.well-known/oauth-authorization-server", "", nil)
	if meta.Status != http.StatusOK {
		t.Fatalf("metadata status = %d, want 200", meta.Status)
	}
	var metaDoc map[string]any
	if err := json.Unmarshal([]byte(meta.Body), &metaDoc); err != nil {
		t.Fatalf("parse metadata: %v", err)
	}
	if metaDoc["issuer"] != "https://auth.falak.demo.manova.space" ||
		metaDoc["token_endpoint"] != "https://auth.falak.demo.manova.space/oauth/token" ||
		metaDoc["client_id_metadata_document_supported"] != true {
		t.Fatalf("unexpected metadata document: %#v", metaDoc)
	}

	// Token exchange via standard form-urlencoded
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"code-1"},
		"redirect_uri":  {"https://chatgpt.com/connector_platform_oauth_redirect"},
		"client_id":     {"chatgpt-mcp"},
		"code_verifier": {"verifier-123"},
		"resource":      {"https://mcp.falak.demo.manova.space/mcp"},
	}
	tokResp := send(t, base, http.MethodPost, "/oauth/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if tokResp.Status != http.StatusOK {
		t.Fatalf("/oauth/token status = %d, body = %s", tokResp.Status, tokResp.Body)
	}
	if tokResp.CacheControl != "no-store" {
		t.Fatalf("cache-control = %q, want no-store", tokResp.CacheControl)
	}
	if stub.lastExchange.ClientID != "chatgpt-mcp" || stub.lastExchange.GrantType != "authorization_code" {
		t.Fatalf("unexpected exchanged payload: %+v", stub.lastExchange)
	}

	// Invalid grant returns standard OAuth JSON error envelope
	stub.exchangeErr = domain.NewCodedError(domain.KindInvalidArgument, "invalid_grant", "invalid oauth grant")
	badResp := send(t, base, http.MethodPost, "/oauth/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if badResp.Status != http.StatusBadRequest {
		t.Fatalf("bad /oauth/token status = %d, want 400", badResp.Status)
	}
	var errDoc map[string]string
	if err := json.Unmarshal([]byte(badResp.Body), &errDoc); err != nil || errDoc["error"] != "invalid_grant" {
		t.Fatalf("unexpected OAuth error body: %s", badResp.Body)
	}
	stub.exchangeErr = nil

	// Revocation
	revResp := send(t, base, http.MethodPost, "/oauth/revoke", url.Values{"token": {"ref-token"}}.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if revResp.Status != http.StatusOK || stub.lastRevokeToken != "ref-token" {
		t.Fatalf("/oauth/revoke failed: status=%d token=%q", revResp.Status, stub.lastRevokeToken)
	}

	// Authenticated consent helpers & connection management
	unauthed := send(t, base, http.MethodPost, "/api/v1/oauth/clients/resolve", `{"client_id":"chatgpt-mcp"}`, jsonHeaders())
	if unauthed.Status != http.StatusUnauthorized {
		t.Fatalf("unauthed resolve status = %d, want 401", unauthed.Status)
	}

	authHdr := map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer user-access-jwt",
	}
	resClient := send(t, base, http.MethodPost, "/api/v1/oauth/clients/resolve", `{"client_id":"chatgpt-mcp","redirect_uri":"https://chatgpt.com/connector_platform_oauth_redirect"}`, authHdr)
	if resClient.Status != http.StatusOK || stub.lastResolveClientID != "chatgpt-mcp" {
		t.Fatalf("resolve failed: status=%d body=%s", resClient.Status, resClient.Body)
	}

	codeRes := send(t, base, http.MethodPost, "/api/v1/oauth/codes", `{"org_id":"org-1","client_id":"chatgpt-mcp","redirect_uri":"https://chatgpt.com/connector_platform_oauth_redirect","resource":"https://mcp.falak.demo.manova.space/mcp","code_challenge":"abc","code_challenge_method":"S256"}`, authHdr)
	if codeRes.Status != http.StatusOK {
		t.Fatalf("create code failed: status=%d body=%s", codeRes.Status, codeRes.Body)
	}

	listRes := send(t, base, http.MethodGet, "/api/v1/oauth/connections?org_id=org-1", "", authHdr)
	if listRes.Status != http.StatusOK {
		t.Fatalf("list connections failed: status=%d body=%s", listRes.Status, listRes.Body)
	}

	delRes := send(t, base, http.MethodDelete, "/api/v1/oauth/connections/conn-123?org_id=org-1&reason=user_revoked", "", authHdr)
	if delRes.Status != http.StatusOK || stub.lastRevokeConnOrg != "org-1" || stub.lastRevokeConnID != "conn-123" {
		t.Fatalf("delete connection failed: status=%d org=%q id=%q", delRes.Status, stub.lastRevokeConnOrg, stub.lastRevokeConnID)
	}
}
