from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from ddf.domain.models import AggregateRoot

from .types import MembershipStatus, OrganizationStatus


@dataclass(kw_only=True)
class Organization(AggregateRoot):
    """Рабочее пространство DIOS."""

    name: str
    slug: str
    description: str | None = None
    logo_asset_id: UUID | None = None
    status: OrganizationStatus = OrganizationStatus.ACTIVE
    created_by: UUID | None = None


@dataclass(kw_only=True)
class Membership(AggregateRoot):
    """Один период участия пользователя в организации."""

    user_id: UUID
    organization_id: UUID
    status: MembershipStatus = MembershipStatus.ACTIVE
    expires_at: datetime | None = None

    def is_active(self, now: datetime) -> bool:
        return self.status == MembershipStatus.ACTIVE and (self.expires_at is None or now < self.expires_at)
