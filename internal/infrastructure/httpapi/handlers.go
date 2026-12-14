package httpapi

import (
	"net/http"

	"github.com/manovaspace/orbit-api-gateway/internal/application"
	"github.com/manovaspace/orbit-api-gateway/internal/domain"
)

// handlers serves the edge's routes. Every route is a plain net/http handler,
// adapted to Fiber v3 by the server; the shapes below are the external contract.
type handlers struct {
	svc    *application.Service
	client clientAddr
}

func (h *handlers) health(w http.ResponseWriter, _ *http.Request) {
	// The previous net/http server answered without an explicit Content-Type and
	// net/http sniffed text/plain. Set it explicitly so the adapted response is
	// byte-identical and fasthttp never invents a header.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// wrap applies one rate-limit class to a route. Without a limiter the route is
// untouched and writes no rate-limit header.
func (h *handlers) wrap(class string, next http.HandlerFunc) http.HandlerFunc {
	if !h.svc.HasLimiter() {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		decision, err := h.svc.CheckClassLimit(r.Context(), class, h.client.ip(r))
		if err != nil {
			writeLimitError(w, err)
			return
		}
		setRateLimitHeaders(w, decision)
		next(w, r)
	}
}

type otpRequestBody struct {
	Identifier    string `json:"identifier"`
	Channel       string `json:"channel"`
	Email         string `json:"email"`
	CorrelationID string `json:"correlation_id"`
}

type otpVerifyBody struct {
	Identifier string `json:"identifier"`
	Channel    string `json:"channel"`
	Email      string `json:"email"`
	Code       string `json:"code"`
}

type refreshBody struct {
	RefreshToken string `json:"refresh_token"`
}

type loginBody struct {
	Identifier string `json:"identifier"`
	Email      string `json:"email"`
	Password   string `json:"password"`
}

func (h *handlers) requestOTP(w http.ResponseWriter, r *http.Request) {
	var body otpRequestBody
	if !decodeJSONBody(w, r, &body) {
		return
	}
	receipt, err := h.svc.RequestOTP(r.Context(), domain.OTPRequest{
		Identifier:    body.Identifier,
		Channel:       body.Channel,
		Email:         body.Email,
		CorrelationID: body.CorrelationID,
	})
	if err != nil {
		writeLimitError(w, err)
		return
	}
	if receipt.IdentifierLimit != nil {
		setRateLimitHeaders(w, *receipt.IdentifierLimit)
	}
	writeJSON(w, http.StatusOK, map[string]string{"expires_at": receipt.ExpiresAt})
}

func (h *handlers) verifyOTP(w http.ResponseWriter, r *http.Request) {
	var body otpVerifyBody
	if !decodeJSONBody(w, r, &body) {
		return
	}
	tokens, err := h.svc.VerifyOTP(r.Context(), domain.OTPVerification{
		Identifier: body.Identifier,
		Channel:    body.Channel,
		Email:      body.Email,
		Code:       body.Code,
	})
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeTokens(w, tokens)
}

func (h *handlers) login(w http.ResponseWriter, r *http.Request) {
	var body loginBody
	if !decodeJSONBody(w, r, &body) {
		return
	}
	tokens, err := h.svc.Login(r.Context(), domain.PasswordLogin{
		Identifier: body.Identifier,
		Email:      body.Email,
		Password:   body.Password,
	})
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeTokens(w, tokens)
}

func (h *handlers) refreshToken(w http.ResponseWriter, r *http.Request) {
	var body refreshBody
	if !decodeJSONBody(w, r, &body) {
		return
	}
	tokens, err := h.svc.RefreshToken(r.Context(), body.RefreshToken)
	if err != nil {
		writeAppError(w, err)
		return
	}
	writeTokens(w, tokens)
}

func (h *handlers) revokeToken(w http.ResponseWriter, r *http.Request) {
	var body refreshBody
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if err := h.svc.RevokeRefreshToken(r.Context(), body.RefreshToken); err != nil {
		writeAppError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeTokens renders the token envelope. Encoding a map keeps the keys in
// their historical alphabetical order, so the body bytes do not change.
func writeTokens(w http.ResponseWriter, tokens domain.TokenPair) {
	writeJSON(w, http.StatusOK, map[string]string{
		"access_token":  tokens.AccessToken,
		"refresh_token": tokens.RefreshToken,
		"expires_at":    tokens.ExpiresAt,
	})
}
