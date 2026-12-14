package httpapi

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// platformOpenAPIRoutes must stay aligned with the New registrations
// (excluding /healthz, the installer and /api/v1/openapi/*).
var platformOpenAPIRoutes = []struct {
	method string
	path   string
	opID   string
}{
	{"post", "/api/v1/auth/login", "authLogin"},
	{"post", "/api/v1/auth/otp/request", "authOtpRequest"},
	{"post", "/api/v1/auth/otp/verify", "authOtpVerify"},
	{"post", "/api/v1/auth/token/refresh", "authTokenRefresh"},
	{"post", "/api/v1/auth/token/revoke", "authTokenRevoke"},
	{"post", "/api/v1/auth/signup", "authSignup"},
	{"post", "/api/v1/auth/signup/verify", "authSignupVerify"},
	{"post", "/api/v1/auth/google/start", "authGoogleStart"},
	{"post", "/api/v1/auth/google/complete", "authGoogleComplete"},
	{"put", "/api/v1/session/username", "sessionUsernameSet"},
	{"get", "/api/v1/session/sign-in-methods", "sessionSignInMethods"},
	{"put", "/api/v1/session/password", "sessionPasswordSet"},
	{"post", "/api/v1/session/google/link/start", "sessionGoogleLinkStart"},
	{"post", "/api/v1/session/google/link/complete", "sessionGoogleLinkComplete"},
	{"delete", "/api/v1/session/google", "sessionGoogleUnlink"},
	{"post", "/api/v1/session/revoke-all", "sessionRevokeAll"},
	{"get", "/api/v1/flags", "flagsList"},
	{"get", "/api/v1/orgs", "orgList"},
	{"post", "/api/v1/orgs", "orgCreate"},
	{"get", "/api/v1/orgs/{org_id}/members", "orgMembersList"},
	{"post", "/api/v1/orgs/{org_id}/members", "orgMemberAdd"},
	{"delete", "/api/v1/orgs/{org_id}/members/{user_id}", "orgMemberRemove"},
	{"post", "/api/v1/orgs/{org_id}/members/{user_id}/suspend", "orgMemberSuspend"},
	{"post", "/api/v1/orgs/{org_id}/members/{user_id}/reactivate", "orgMemberReactivate"},
	{"put", "/api/v1/orgs/{org_id}/members/{user_id}/role", "orgMemberRoleSet"},
	{"put", "/api/v1/orgs/{org_id}/slug", "orgSlugSet"},
	{"get", "/api/v1/public/tenants/{slug}", "tenantResolve"},
	{"post", "/api/v1/orgs/{org_id}/invites", "orgInviteCreate"},
	{"get", "/api/v1/orgs/{org_id}/invites", "orgInviteList"},
	{"delete", "/api/v1/orgs/{org_id}/invites/{invite_id}", "orgInviteRevoke"},
	{"post", "/api/v1/invites/accept", "inviteAccept"},
	{"post", "/api/v1/public/invites/preview", "invitePreview"},
	{"post", "/api/v1/public/invites/phone-code", "invitePhoneCodeRequest"},
	{"post", "/api/v1/public/invites/accept", "inviteAcceptSignup"},
	{"post", "/api/v1/session/org", "sessionSelectOrg"},
	{"post", "/api/v1/staff/orgs", "staffOrgProvision"},
	{"get", "/api/v1/staff/orgs/{org_id}", "staffOrgGet"},
	{"post", "/api/v1/staff/orgs/{org_id}/owner-invites", "staffOrgOwnerInviteCreate"},
	{"get", "/api/v1/staff/users", "staffUsersList"},
	{"get", "/api/v1/staff/users/{user_id}", "staffUserGet"},
	{"post", "/api/v1/staff/users/{user_id}/disable", "staffUserDisable"},
	{"post", "/api/v1/staff/users/{user_id}/enable", "staffUserEnable"},
	{"get", "/api/v1/staff/audit-events", "staffAuditEventsList"},
	{"post", "/api/v1/system/ownership/challenge", "systemOwnershipChallenge"},
	{"post", "/api/v1/system/ownership/verify", "systemOwnershipVerify"},
	{"post", "/api/v1/dev/onboard/claim", "devOnboardClaim"},
	{"post", "/api/v1/admin/challenge", "adminChallenge"},
	{"post", "/api/v1/admin/verify", "adminVerify"},
	{"post", "/api/v1/onboard/claim", "onboardClaim"},
	{"get", "/.well-known/oauth-authorization-server", "oauthAuthorizationServerMetadata"},
	{"post", "/oauth/token", "oauthTokenExchange"},
	{"post", "/oauth/revoke", "oauthTokenRevoke"},
	{"post", "/api/v1/oauth/clients/resolve", "oauthClientResolve"},
	{"post", "/api/v1/oauth/codes", "oauthCodeCreate"},
	{"get", "/api/v1/oauth/connections", "oauthConnectionsList"},
	{"delete", "/api/v1/oauth/connections/{connection_id}", "oauthConnectionRevoke"},
}

type openAPIDoc struct {
	Paths map[string]map[string]struct {
		OperationID string `yaml:"operationId"`
	} `yaml:"paths"`
	Components struct {
		Schemas map[string]any `yaml:"schemas"`
	} `yaml:"components"`
}

func TestOpenAPISpecParity(t *testing.T) {
	body, err := os.ReadFile("../../../openapi/openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}

	var doc openAPIDoc
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}

	for _, want := range platformOpenAPIRoutes {
		operations, ok := doc.Paths[want.path]
		if !ok {
			t.Errorf("openapi.yaml missing path %q", want.path)
			continue
		}
		operation, ok := operations[want.method]
		if !ok {
			t.Errorf("openapi.yaml missing %s %s", want.method, want.path)
			continue
		}
		if operation.OperationID != want.opID {
			t.Errorf("%s %s: operationId=%q want %q", want.method, want.path, operation.OperationID, want.opID)
		}
	}

	for path, methods := range doc.Paths {
		for method := range methods {
			if !isDocumentedPlatformRoute(method, path) {
				t.Errorf("openapi.yaml has undocumented platform route %s %s (add to New + platformOpenAPIRoutes)", method, path)
			}
		}
	}

	for _, schema := range []string{"TokenPair", "OtpRequestResponse", "ErrorEnvelope"} {
		if _, ok := doc.Components.Schemas[schema]; !ok {
			t.Errorf("openapi.yaml missing schema %q", schema)
		}
	}
}

func isDocumentedPlatformRoute(method, path string) bool {
	for _, route := range platformOpenAPIRoutes {
		if route.method == method && route.path == path {
			return true
		}
	}
	return false
}
