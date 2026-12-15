package application

import (
	"context"
	"strings"

	"github.com/manovaspace/orbit-api-gateway/internal/domain"
)

// ProvisionStaffOrg creates an organization for a staff caller. The reason, the
// owner contact and the idempotency key are checked here, before orbit-auth sees
// them.
func (s *Service) ProvisionStaffOrg(ctx context.Context, actor domain.StaffActor, in domain.StaffProvisionRequest) (domain.StaffProvisioned, error) {
	reason, err := domain.NormalizeStaffReason(actor.Reason)
	if err != nil {
		return domain.StaffProvisioned{}, err
	}
	email, phone, err := domain.NormalizeOwnerContact(in.OwnerEmail, in.OwnerPhone)
	if err != nil {
		return domain.StaffProvisioned{}, err
	}
	key, err := domain.NormalizeStaffIdempotencyKey(in.IdempotencyKey)
	if err != nil {
		return domain.StaffProvisioned{}, err
	}
	acceptURL, err := domain.NormalizeAcceptURL(in.AcceptURL)
	if err != nil {
		return domain.StaffProvisioned{}, err
	}
	in.AcceptURL = acceptURL
	actor.Reason = reason
	in.Name = strings.TrimSpace(in.Name)
	in.Slug = strings.TrimSpace(in.Slug)
	in.OwnerEmail, in.OwnerPhone, in.IdempotencyKey = email, phone, key
	return s.staffOrgs.ProvisionOrganization(ctx, actor, in)
}

// ListStaffOrgs pages through organizations. A read carries no reason.
func (s *Service) ListStaffOrgs(ctx context.Context, subject string, in domain.StaffOrgListRequest) (domain.StaffOrgPage, error) {
	if in.PageSize < 0 || in.PageSize > staffUserPageSizeMax {
		return domain.StaffOrgPage{}, domain.NewError(domain.KindInvalidArgument, "page_size must be between 0 and 100")
	}
	return s.staffOrgs.ListOrganizations(ctx, domain.StaffActor{Subject: subject}, in)
}

// GetStaffOrg returns one organization with its members and pending invitations.
// A read carries no reason.
func (s *Service) GetStaffOrg(ctx context.Context, subject, orgID string) (domain.StaffOrgDetail, error) {
	id, err := domain.NormalizeStaffOrgID(orgID)
	if err != nil {
		return domain.StaffOrgDetail{}, err
	}
	return s.staffOrgs.GetOrganization(ctx, domain.StaffActor{Subject: subject}, id)
}

// SuspendStaffOrg suspends an organization. The reason and organization id are
// checked here.
func (s *Service) SuspendStaffOrg(ctx context.Context, actor domain.StaffActor, orgID string) (domain.StaffOrganization, error) {
	return s.changeStaffOrgStatus(ctx, actor, orgID, s.staffOrgs.SuspendOrganization)
}

// ReactivateStaffOrg reactivates a suspended organization. The reason and
// organization id are checked here.
func (s *Service) ReactivateStaffOrg(ctx context.Context, actor domain.StaffActor, orgID string) (domain.StaffOrganization, error) {
	return s.changeStaffOrgStatus(ctx, actor, orgID, s.staffOrgs.ReactivateOrganization)
}

func (s *Service) changeStaffOrgStatus(
	ctx context.Context,
	actor domain.StaffActor,
	orgID string,
	write func(context.Context, domain.StaffActor, string) (domain.StaffOrganization, error),
) (domain.StaffOrganization, error) {
	reason, err := domain.NormalizeStaffReason(actor.Reason)
	if err != nil {
		return domain.StaffOrganization{}, err
	}
	id, err := domain.NormalizeStaffOrgID(orgID)
	if err != nil {
		return domain.StaffOrganization{}, err
	}
	actor.Reason = reason
	return write(ctx, actor, id)
}

// SetStaffOrgSlug updates an organization's slug. The reason, organization id
// and non-empty slug are checked here.
func (s *Service) SetStaffOrgSlug(ctx context.Context, actor domain.StaffActor, orgID, slug string) (domain.StaffOrganization, error) {
	reason, err := domain.NormalizeStaffReason(actor.Reason)
	if err != nil {
		return domain.StaffOrganization{}, err
	}
	id, err := domain.NormalizeStaffOrgID(orgID)
	if err != nil {
		return domain.StaffOrganization{}, err
	}
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return domain.StaffOrganization{}, domain.NewError(domain.KindInvalidArgument, "slug is required")
	}
	actor.Reason = reason
	return s.staffOrgs.SetOrganizationSlug(ctx, actor, id, slug)
}

// ReinviteStaffOwner issues a new owner invitation for an organization. The
// reason, the organization id and the owner contact are checked here.
func (s *Service) ReinviteStaffOwner(ctx context.Context, actor domain.StaffActor, in domain.StaffOwnerInviteRequest) (domain.StaffOwnerInvite, error) {
	reason, err := domain.NormalizeStaffReason(actor.Reason)
	if err != nil {
		return domain.StaffOwnerInvite{}, err
	}
	id, err := domain.NormalizeStaffOrgID(in.OrgID)
	if err != nil {
		return domain.StaffOwnerInvite{}, err
	}
	email, phone, err := domain.NormalizeOwnerContact(in.OwnerEmail, in.OwnerPhone)
	if err != nil {
		return domain.StaffOwnerInvite{}, err
	}
	acceptURL, err := domain.NormalizeAcceptURL(in.AcceptURL)
	if err != nil {
		return domain.StaffOwnerInvite{}, err
	}
	actor.Reason = reason
	in.OrgID, in.OwnerEmail, in.OwnerPhone, in.AcceptURL = id, email, phone, acceptURL
	return s.staffOrgs.ReinviteOwner(ctx, actor, in)
}
