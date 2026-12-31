from datetime import datetime
from uuid import UUID

from src.organizations.domain.models import Membership, Organization
from src.organizations.domain.types import OrganizationStatus
from src.organizations.public import Member


def active_member(
    organization: Organization,
    membership: Membership,
    *,
    user_id: UUID,
    now: datetime,
) -> Member | None:
    if organization.status != OrganizationStatus.ACTIVE or organization.deleted_at is not None:
        return None
    if membership.user_id != user_id or membership.organization_id != organization.id:
        return None
    if membership.deleted_at is not None or not membership.is_active(now):
        return None
    return Member(organization_id=organization.id, membership_id=membership.id)
