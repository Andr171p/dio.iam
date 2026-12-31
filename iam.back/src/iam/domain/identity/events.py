from typing import ClassVar

from dataclasses import dataclass
from uuid import UUID

from ddf.domain.events import Event


@dataclass(frozen=True, kw_only=True)
class UserRegistered(Event):
    event_type: ClassVar[str] = "iam.user.registered"

    user_id: UUID


@dataclass(frozen=True, kw_only=True)
class UserActivated(Event):
    event_type: ClassVar[str] = "iam.user.activated"

    user_id: UUID


@dataclass(frozen=True, kw_only=True)
class UserSuspended(Event):
    event_type: ClassVar[str] = "iam.user.suspended"

    user_id: UUID


@dataclass(frozen=True, kw_only=True)
class UserDeleted(Event):
    event_type: ClassVar[str] = "iam.user.deleted"

    user_id: UUID


@dataclass(frozen=True, kw_only=True)
class ProfileUpdated(Event):
    event_type: ClassVar[str] = "iam.profile.updated"

    user_id: UUID


@dataclass(frozen=True, kw_only=True)
class EmailVerified(Event):
    event_type: ClassVar[str] = "iam.email.verified"

    user_id: UUID
    email_id: UUID


@dataclass(frozen=True, kw_only=True)
class PrimaryEmailChanged(Event):
    event_type: ClassVar[str] = "iam.email.primary_changed"

    user_id: UUID
    email_id: UUID


@dataclass(frozen=True, kw_only=True)
class EmailRemoved(Event):
    event_type: ClassVar[str] = "iam.email.removed"

    user_id: UUID
    email_id: UUID
