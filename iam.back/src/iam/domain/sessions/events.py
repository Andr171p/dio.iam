from typing import ClassVar

from dataclasses import dataclass
from uuid import UUID

from ddf.domain.events import Event


@dataclass(frozen=True, kw_only=True)
class SessionStarted(Event):
    event_type: ClassVar[str] = "iam.session.started"

    session_id: UUID
    user_id: UUID


@dataclass(frozen=True, kw_only=True)
class SessionRevoked(Event):
    event_type: ClassVar[str] = "iam.session.revoked"

    session_id: UUID
    user_id: UUID
