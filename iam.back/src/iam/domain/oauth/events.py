from typing import ClassVar

from dataclasses import dataclass
from uuid import UUID

from ddf.domain.events import Event, PublicEvent


@dataclass(frozen=True, kw_only=True)
class ConsentRevoked(Event):
    event_type: ClassVar[str] = "iam.consent.revoked"
    consent_id: UUID


@dataclass(frozen=True, kw_only=True)
class GrantRevoked(PublicEvent):
    event_type: ClassVar[str] = "iam.grant.revoked"
    grant_id: UUID
    session_id: UUID


@dataclass(frozen=True, kw_only=True)
class RefreshTokenReused(Event):
    event_type: ClassVar[str] = "iam.refresh_token.reused"
    grant_id: UUID
    token_id: UUID
