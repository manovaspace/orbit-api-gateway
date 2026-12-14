package application

import (
	"context"

	"github.com/manovaspace/orbit-api-gateway/internal/domain"
)

func (s *Service) ResolveOAuthClient(ctx context.Context, clientID, redirectURI string, scopes []string) (domain.OAuthClientMetadata, error) {
	return s.oauth.ResolveOAuthClient(ctx, clientID, redirectURI, scopes)
}

func (s *Service) CreateOAuthAuthorizationCode(ctx context.Context, in domain.OAuthCodeRequest, accessToken string) (domain.OAuthCodeResult, error) {
	return s.oauth.CreateOAuthAuthorizationCode(ctx, in, accessToken)
}

func (s *Service) ExchangeOAuthToken(ctx context.Context, req domain.OAuthTokenExchange) (domain.OAuthTokenPair, error) {
	return s.oauth.ExchangeOAuthToken(ctx, req)
}

func (s *Service) RevokeOAuthToken(ctx context.Context, token, clientID, clientSecret string) error {
	return s.oauth.RevokeOAuthToken(ctx, token, clientID, clientSecret)
}

func (s *Service) ListOAuthConnections(ctx context.Context, orgID, targetUserID, accessToken string) ([]domain.OAuthConnection, error) {
	return s.oauth.ListOAuthConnections(ctx, orgID, targetUserID, accessToken)
}

func (s *Service) RevokeOAuthConnection(ctx context.Context, orgID, connectionID, reason, accessToken string) error {
	return s.oauth.RevokeOAuthConnection(ctx, orgID, connectionID, reason, accessToken)
}
