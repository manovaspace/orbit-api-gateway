package auth

import (
	"context"

	authv1 "github.com/manovaspace/orbit-auth/api/auth/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/manovaspace/orbit-api-gateway/internal/domain"
)

// ResolveOAuthClient validates client metadata and requested scopes.
func (c *Client) ResolveOAuthClient(ctx context.Context, clientID, redirectURI string, scopes []string) (domain.OAuthClientMetadata, error) {
	resp, err := c.oauth.ResolveOAuthClient(ctx, &authv1.ResolveOAuthClientRequest{
		ClientId:    clientID,
		RedirectUri: redirectURI,
		Scopes:      scopes,
	})
	if err != nil {
		return domain.OAuthClientMetadata{}, oauthUpstreamError(err)
	}
	return domain.OAuthClientMetadata{
		ClientID:     resp.GetClientId(),
		ClientName:   resp.GetClientName(),
		RedirectURIs: resp.GetRedirectUris(),
		Scopes:       resp.GetScopes(),
		IsPublic:     resp.GetIsPublic(),
		Source:       resp.GetSource(),
	}, nil
}

// CreateOAuthAuthorizationCode issues a single-use PKCE authorization code for
// the verified bearer caller.
func (c *Client) CreateOAuthAuthorizationCode(ctx context.Context, in domain.OAuthCodeRequest, accessToken string) (domain.OAuthCodeResult, error) {
	resp, err := c.oauth.CreateOAuthAuthorizationCode(callerContext(ctx, accessToken), &authv1.CreateOAuthAuthorizationCodeRequest{
		OrgId:               in.OrgID,
		ClientId:            in.ClientID,
		RedirectUri:         in.RedirectURI,
		Resource:            in.Resource,
		Scopes:              in.Scopes,
		CodeChallenge:       in.CodeChallenge,
		CodeChallengeMethod: in.CodeChallengeMethod,
	})
	if err != nil {
		return domain.OAuthCodeResult{}, oauthUpstreamError(err)
	}
	return domain.OAuthCodeResult{
		Code:         resp.GetCode(),
		ConnectionID: resp.GetConnectionId(),
		ClientName:   resp.GetClientName(),
		Scopes:       resp.GetScopes(),
		ExpiresAt:    resp.GetExpiresAt(),
	}, nil
}

// ExchangeOAuthToken exchanges an authorization code or refresh token.
func (c *Client) ExchangeOAuthToken(ctx context.Context, req domain.OAuthTokenExchange) (domain.OAuthTokenPair, error) {
	resp, err := c.oauth.ExchangeOAuthToken(ctx, &authv1.ExchangeOAuthTokenRequest{
		GrantType:    req.GrantType,
		Code:         req.Code,
		RedirectUri:  req.RedirectURI,
		ClientId:     req.ClientID,
		ClientSecret: req.ClientSecret,
		CodeVerifier: req.CodeVerifier,
		RefreshToken: req.RefreshToken,
		Resource:     req.Resource,
	})
	if err != nil {
		return domain.OAuthTokenPair{}, oauthUpstreamError(err)
	}
	return domain.OAuthTokenPair{
		AccessToken:  resp.GetAccessToken(),
		RefreshToken: resp.GetRefreshToken(),
		TokenType:    resp.GetTokenType(),
		ExpiresIn:    resp.GetExpiresIn(),
		Scope:        resp.GetScope(),
		Resource:     resp.GetResource(),
	}, nil
}

// RevokeOAuthToken revokes an OAuth refresh token and its connection.
func (c *Client) RevokeOAuthToken(ctx context.Context, token, clientID, clientSecret string) error {
	_, err := c.oauth.RevokeOAuthToken(ctx, &authv1.RevokeOAuthTokenRequest{
		Token:        token,
		ClientId:     clientID,
		ClientSecret: clientSecret,
	})
	return oauthUpstreamError(err)
}

// ListOAuthConnections lists active OAuth connections in orgID.
func (c *Client) ListOAuthConnections(ctx context.Context, orgID, targetUserID, accessToken string) ([]domain.OAuthConnection, error) {
	resp, err := c.oauth.ListOAuthConnections(callerContext(ctx, accessToken), &authv1.ListOAuthConnectionsRequest{
		OrgId:  orgID,
		UserId: targetUserID,
	})
	if err != nil {
		return nil, oauthUpstreamError(err)
	}
	out := make([]domain.OAuthConnection, 0, len(resp.GetConnections()))
	for _, item := range resp.GetConnections() {
		out = append(out, domain.OAuthConnection{
			ID:         item.GetId(),
			UserID:     item.GetUserId(),
			OrgID:      item.GetOrgId(),
			ClientID:   item.GetClientId(),
			ClientName: item.GetClientName(),
			Resource:   item.GetResource(),
			Scopes:     item.GetScopes(),
			CreatedAt:  item.GetCreatedAt(),
			LastUsedAt: item.GetLastUsedAt(),
		})
	}
	return out, nil
}

// RevokeOAuthConnection revokes one delegated OAuth connection.
func (c *Client) RevokeOAuthConnection(ctx context.Context, orgID, connectionID, reason, accessToken string) error {
	_, err := c.oauth.RevokeOAuthConnection(callerContext(ctx, accessToken), &authv1.RevokeOAuthConnectionRequest{
		OrgId:        orgID,
		ConnectionId: connectionID,
		Reason:       reason,
	})
	return oauthUpstreamError(err)
}

func oauthUpstreamError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return orgUpstreamError(err)
	}
	switch st.Message() {
	case "invalid oauth client":
		return domain.NewCodedError(domain.KindUnauthenticated, "invalid_client", st.Message())
	case "invalid oauth grant":
		return domain.NewCodedError(domain.KindInvalidArgument, "invalid_grant", st.Message())
	case "invalid oauth redirect_uri", "invalid oauth code_challenge":
		return domain.NewCodedError(domain.KindInvalidArgument, "invalid_request", st.Message())
	case "invalid oauth scope":
		return domain.NewCodedError(domain.KindInvalidArgument, "invalid_scope", st.Message())
	case "invalid oauth resource":
		return domain.NewCodedError(domain.KindInvalidArgument, "invalid_target", st.Message())
	}
	if st.Code() == codes.NotFound && st.Message() == "oauth client not found" {
		return domain.NewCodedError(domain.KindInvalidArgument, "invalid_client", st.Message())
	}
	return orgUpstreamError(err)
}
