package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/manovaspace/orbit-api-gateway/internal/domain"
)

const (
	routeOAuthMetadata       = "/.well-known/oauth-authorization-server"
	routeOAuthToken          = "/oauth/token"
	routeOAuthRevoke         = "/oauth/revoke"
	routeOAuthClientsResolve = "/api/v1/oauth/clients/resolve"
	routeOAuthCodes          = "/api/v1/oauth/codes"
	routeOAuthConnections    = "/api/v1/oauth/connections"
	routeOAuthConnection     = "/api/v1/oauth/connections/{connection_id}"
)

func (h *handlers) registerOAuthRoutes(mux *http.ServeMux, issuer string) {
	if trimmed := strings.TrimRight(strings.TrimSpace(issuer), "/"); trimmed != "" {
		mux.HandleFunc("GET "+routeOAuthMetadata, h.oauthServerMetadata(trimmed))
	}
	mux.HandleFunc("POST "+routeOAuthToken, h.wrapIP(routeOAuthToken, domain.OrgRouteIPLimit, h.oauthToken))
	mux.HandleFunc("POST "+routeOAuthRevoke, h.wrapIP(routeOAuthRevoke, domain.OrgRouteIPLimit, h.oauthRevoke))
	mux.HandleFunc("POST "+routeOAuthClientsResolve, h.wrapIP(routeOAuthClientsResolve, domain.OrgRouteIPLimit, h.oauthResolveClient))
	mux.HandleFunc("POST "+routeOAuthCodes, h.wrapIP(routeOAuthCodes, domain.OrgRouteIPLimit, h.oauthCreateCode))
	mux.HandleFunc("GET "+routeOAuthConnections, h.wrapIP(routeOAuthConnections, domain.OrgRouteIPLimit, h.oauthListConnections))
	mux.HandleFunc("DELETE "+routeOAuthConnection, h.wrapIP(routeOAuthConnection, domain.OrgRouteIPLimit, h.oauthRevokeConnection))
}

func (h *handlers) oauthServerMetadata(issuer string) http.HandlerFunc {
	payload := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/oauth/authorize",
		"token_endpoint":                        issuer + "/oauth/token",
		"revocation_endpoint":                   issuer + "/oauth/revoke",
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                      []string{"mcp:read", "mcp:write"},
		"client_id_metadata_document_supported": true,
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		writeJSON(w, http.StatusOK, payload)
	}
}

type oauthTokenPayload struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	CodeVerifier string `json:"code_verifier"`
	RefreshToken string `json:"refresh_token"`
	Resource     string `json:"resource"`
	Token        string `json:"token"`
}

func decodeOAuthFormOrJSON(w http.ResponseWriter, r *http.Request) (oauthTokenPayload, bool, bool) {
	var p oauthTokenPayload
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/json") {
		if !decodeJSONBody(w, r, &p) {
			return p, false, false
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, maxAuthBody)
		if err := r.ParseForm(); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body", false)
			return p, false, false
		}
		p = oauthTokenPayload{
			GrantType:    r.PostForm.Get("grant_type"),
			Code:         r.PostForm.Get("code"),
			RedirectURI:  r.PostForm.Get("redirect_uri"),
			ClientID:     r.PostForm.Get("client_id"),
			ClientSecret: r.PostForm.Get("client_secret"),
			CodeVerifier: r.PostForm.Get("code_verifier"),
			RefreshToken: r.PostForm.Get("refresh_token"),
			Resource:     r.PostForm.Get("resource"),
			Token:        r.PostForm.Get("token"),
		}
	}

	basicID, basicSecret, usedBasic := r.BasicAuth()
	if usedBasic {
		if p.ClientID != "" && p.ClientID != basicID {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "multiple client authentication credentials", false)
			return p, true, false
		}
		p.ClientID = basicID
		if p.ClientSecret == "" {
			p.ClientSecret = basicSecret
		}
	}
	return p, usedBasic, true
}

func (h *handlers) oauthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	p, usedBasic, ok := decodeOAuthFormOrJSON(w, r)
	if !ok {
		return
	}
	switch p.GrantType {
	case "authorization_code", "refresh_token":
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token", false)
		return
	}

	tok, err := h.svc.ExchangeOAuthToken(r.Context(), domain.OAuthTokenExchange{
		GrantType:    p.GrantType,
		Code:         p.Code,
		RedirectURI:  p.RedirectURI,
		ClientID:     p.ClientID,
		ClientSecret: p.ClientSecret,
		CodeVerifier: p.CodeVerifier,
		RefreshToken: p.RefreshToken,
		Resource:     p.Resource,
	})
	if err != nil {
		if failure, has := domain.AsError(err); has && failure.Code != "" {
			statusCode := http.StatusBadRequest
			if failure.Code == "invalid_client" {
				statusCode = http.StatusUnauthorized
			}
			writeOAuthError(w, statusCode, failure.Code, failure.Message, usedBasic)
			return
		}
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  tok.AccessToken,
		"refresh_token": tok.RefreshToken,
		"token_type":    tok.TokenType,
		"expires_in":    tok.ExpiresIn,
		"scope":         tok.Scope,
		"resource":      tok.Resource,
	})
}

func (h *handlers) oauthRevoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, usedBasic, ok := decodeOAuthFormOrJSON(w, r)
	if !ok {
		return
	}
	if err := h.svc.RevokeOAuthToken(r.Context(), p.Token, p.ClientID, p.ClientSecret); err != nil {
		if failure, has := domain.AsError(err); has && failure.Code == "invalid_client" {
			writeOAuthError(w, http.StatusUnauthorized, failure.Code, failure.Message, usedBasic)
			return
		}
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{})
}

type oauthResolveClientBody struct {
	ClientID    string   `json:"client_id"`
	RedirectURI string   `json:"redirect_uri"`
	Scopes      []string `json:"scopes"`
}

func (h *handlers) oauthResolveClient(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireBearer(w, r); !ok {
		return
	}
	var body oauthResolveClientBody
	if !decodeJSONBody(w, r, &body) {
		return
	}
	meta, err := h.svc.ResolveOAuthClient(r.Context(), body.ClientID, body.RedirectURI, body.Scopes)
	if err != nil {
		writeAppError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"client_id":     meta.ClientID,
		"client_name":   meta.ClientName,
		"redirect_uris": meta.RedirectURIs,
		"scopes":        meta.Scopes,
		"is_public":     meta.IsPublic,
		"source":        meta.Source,
	})
}

type oauthCreateCodeBody struct {
	OrgID               string   `json:"org_id"`
	ClientID            string   `json:"client_id"`
	RedirectURI         string   `json:"redirect_uri"`
	Resource            string   `json:"resource"`
	Scopes              []string `json:"scopes"`
	CodeChallenge       string   `json:"code_challenge"`
	CodeChallengeMethod string   `json:"code_challenge_method"`
}

func (h *handlers) oauthCreateCode(w http.ResponseWriter, r *http.Request) {
	bearer, ok := h.requireBearer(w, r)
	if !ok {
		return
	}
	var body oauthCreateCodeBody
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.OrgID) != "" {
		if !h.checkOrgLimit(w, r, body.OrgID, bearer, routeOAuthCodes) {
			return
		}
	}
	res, err := h.svc.CreateOAuthAuthorizationCode(r.Context(), domain.OAuthCodeRequest{
		OrgID:               body.OrgID,
		ClientID:            body.ClientID,
		RedirectURI:         body.RedirectURI,
		Resource:            body.Resource,
		Scopes:              body.Scopes,
		CodeChallenge:       body.CodeChallenge,
		CodeChallengeMethod: body.CodeChallengeMethod,
	}, bearer)
	if err != nil {
		writeAppError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"code":          res.Code,
		"connection_id": res.ConnectionID,
		"client_name":   res.ClientName,
		"scopes":        res.Scopes,
		"expires_at":    res.ExpiresAt,
	})
}

type oauthConnectionJSON struct {
	ID         string   `json:"id"`
	UserID     string   `json:"user_id"`
	OrgID      string   `json:"org_id"`
	ClientID   string   `json:"client_id"`
	ClientName string   `json:"client_name"`
	Resource   string   `json:"resource"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
}

func (h *handlers) oauthListConnections(w http.ResponseWriter, r *http.Request) {
	bearer, ok := h.requireBearer(w, r)
	if !ok {
		return
	}
	orgID := strings.TrimSpace(r.URL.Query().Get("org_id"))
	if orgID == "" {
		writeJSON(w, http.StatusBadRequest, errorEnvelope("org_id is required", ""))
		return
	}
	if !h.checkOrgLimit(w, r, orgID, bearer, routeOAuthConnections) {
		return
	}
	targetUserID := strings.TrimSpace(r.URL.Query().Get("user_id"))
	list, err := h.svc.ListOAuthConnections(r.Context(), orgID, targetUserID, bearer)
	if err != nil {
		writeAppError(w, err)
		return
	}
	out := make([]oauthConnectionJSON, 0, len(list))
	for _, c := range list {
		out = append(out, oauthConnectionJSON{
			ID:         c.ID,
			UserID:     c.UserID,
			OrgID:      c.OrgID,
			ClientID:   c.ClientID,
			ClientName: c.ClientName,
			Resource:   c.Resource,
			Scopes:     c.Scopes,
			CreatedAt:  c.CreatedAt,
			LastUsedAt: c.LastUsedAt,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"connections": out})
}

func (h *handlers) oauthRevokeConnection(w http.ResponseWriter, r *http.Request) {
	bearer, ok := h.requireBearer(w, r)
	if !ok {
		return
	}
	connectionID := strings.TrimSpace(r.PathValue("connection_id"))
	orgID := strings.TrimSpace(r.URL.Query().Get("org_id"))
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	if r.Body != nil && r.ContentLength > 0 {
		var body struct {
			OrgID  string `json:"org_id"`
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if orgID == "" {
			orgID = strings.TrimSpace(body.OrgID)
		}
		if reason == "" {
			reason = strings.TrimSpace(body.Reason)
		}
	}
	if orgID == "" || connectionID == "" {
		writeJSON(w, http.StatusBadRequest, errorEnvelope("org_id and connection_id are required", ""))
		return
	}
	if !h.checkOrgLimit(w, r, orgID, bearer, routeOAuthConnection) {
		return
	}
	if err := h.svc.RevokeOAuthConnection(r.Context(), orgID, connectionID, reason, bearer); err != nil {
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, revokeResponse{Status: revokeStatus})
}

func writeOAuthError(w http.ResponseWriter, statusCode int, oauthErr, desc string, basic bool) {
	if statusCode == http.StatusUnauthorized && basic {
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
	}
	body := map[string]string{"error": oauthErr}
	if desc != "" {
		body["error_description"] = desc
	}
	writeJSON(w, statusCode, body)
}
