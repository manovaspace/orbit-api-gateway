package domain

import "context"

// OAuthClientMetadata describes a resolved OAuth 2.1 client for consent UI.
type OAuthClientMetadata struct {
	ClientID     string
	ClientName   string
	RedirectURIs []string
	Scopes       []string
	IsPublic     bool
	Source       string
}

// OAuthCodeRequest issues an authorization code after user consent.
type OAuthCodeRequest struct {
	OrgID               string
	ClientID            string
	RedirectURI         string
	Resource            string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
}

// OAuthCodeResult carries the issued authorization code and connection metadata.
type OAuthCodeResult struct {
	Code         string
	ConnectionID string
	ClientName   string
	Scopes       []string
	ExpiresAt    string
}

// OAuthTokenExchange is the payload for POST /oauth/token.
type OAuthTokenExchange struct {
	GrantType    string
	Code         string
	RedirectURI  string
	ClientID     string
	ClientSecret string
	CodeVerifier string
	RefreshToken string
	Resource     string
}

// OAuthTokenPair is the RFC 6749 OAuth token response.
type OAuthTokenPair struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int64
	Scope        string
	Resource     string
}

// OAuthConnection describes one delegated OAuth connection in an organization.
type OAuthConnection struct {
	ID         string
	UserID     string
	OrgID      string
	ClientID   string
	ClientName string
	Resource   string
	Scopes     []string
	CreatedAt  string
	LastUsedAt string
}

// OAuthConnectionStatus reports live active status for one connection ID.
type OAuthConnectionStatus struct {
	Active        bool
	RevokedReason string
	UserID        string
	OrgID         string
	ClientID      string
	Resource      string
	Scopes        []string
}

// OAuthService is the upstream OAuth 2.1 Authorization Server port.
type OAuthService interface {
	ResolveOAuthClient(ctx context.Context, clientID, redirectURI string, scopes []string) (OAuthClientMetadata, error)
	CreateOAuthAuthorizationCode(ctx context.Context, in OAuthCodeRequest, accessToken string) (OAuthCodeResult, error)
	ExchangeOAuthToken(ctx context.Context, req OAuthTokenExchange) (OAuthTokenPair, error)
	RevokeOAuthToken(ctx context.Context, token, clientID, clientSecret string) error
	ListOAuthConnections(ctx context.Context, orgID, targetUserID, accessToken string) ([]OAuthConnection, error)
	RevokeOAuthConnection(ctx context.Context, orgID, connectionID, reason, accessToken string) error
}
