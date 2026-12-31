from typing import Final

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from ddf.domain.exceptions import InvalidStateError, InvariantViolationError
from ddf.domain.models import AggregateRoot, Entity
from ddf.domain.vo import Email, Username

from .events import (
    EmailRemoved,
    EmailVerified,
    PrimaryEmailChanged,
    ProfileUpdated,
    UserActivated,
    UserDeleted,
    UserSuspended,
)
from .types import UserStatus


class _UnsetType:
    pass


UNSET: Final[_UnsetType] = _UnsetType()


@dataclass(kw_only=True)
class EmailAddress(Entity):
    """Подтверждение адреса само по себе не разрешает восстановление аккаунта."""

    user_id: UUID
    email: Email = field(repr=False)
    verified_at: datetime | None = None
    is_primary: bool = False

    def __post_init__(self) -> None:
        if self.is_primary and not self.verified:
            raise InvariantViolationError("A primary email must be verified.")

    @property
    def verified(self) -> bool:
        return self.verified_at is not None


@dataclass(kw_only=True)
class User(AggregateRoot):
    """Глобальный аккаунт DIOS ID. Членства и способы входа имеют свой жизненный цикл."""

    status: UserStatus = UserStatus.ACTIVE
    username: Username | None = None
    display_name: str | None = None
    avatar_asset_id: UUID | None = None
    emails: tuple[EmailAddress, ...] = field(default=(), repr=False)

    @property
    def is_active(self) -> bool:
        return self.status == UserStatus.ACTIVE and not self.is_deleted

    @property
    def primary_email(self) -> EmailAddress | None:
        return next((address for address in self.emails if address.is_primary), None)

    def require_active(self) -> None:
        if not self.is_active:
            raise InvalidStateError("User is not active.")

    def suspend(self, *, now: datetime) -> None:
        if self.status == UserStatus.SUSPENDED:
            return

        self.require_active()
        self.status = UserStatus.SUSPENDED
        self.updated_at = now
        self.register_event(UserSuspended(user_id=self.id, occurred_on=now))

    def activate(self, *, now: datetime) -> None:
        if self.is_active:
            return

        if self.is_deleted or self.status not in (UserStatus.PENDING, UserStatus.SUSPENDED):
            raise InvalidStateError("User cannot be activated.")

        self.status = UserStatus.ACTIVE
        self.updated_at = now
        self.register_event(UserActivated(user_id=self.id, occurred_on=now))

    def delete(self, *, now: datetime) -> None:
        if self.is_deleted:
            return

        self.status = UserStatus.DELETED
        self.deleted_at = self.updated_at = now
        self.register_event(UserDeleted(user_id=self.id, occurred_on=now))

    def update_profile(
        self,
        *,
        username: Username | _UnsetType = UNSET,
        display_name: str | _UnsetType | None = UNSET,
        avatar_asset_id: UUID | _UnsetType | None = UNSET,
        now: datetime,
    ) -> None:
        self.require_active()

        updates = {"username": username, "display_name": display_name, "avatar_asset_id": avatar_asset_id}
        changed = False

        for field_name, value in updates.items():
            if value is UNSET or getattr(self, field_name) == value:
                continue

            setattr(self, field_name, value)
            changed = True

        if changed:
            self.updated_at = now
            self.register_event(ProfileUpdated(user_id=self.id, occurred_on=now))

    def add_email(self, email: Email, *, now: datetime) -> EmailAddress:
        self.require_active()

        if any(address.email == email for address in self.emails):
            raise InvariantViolationError("Email already added.")

        address = EmailAddress(user_id=self.id, email=email, created_at=now, updated_at=now)

        self.emails = (*self.emails, address)
        self.updated_at = now

        return address

    def verify_email(self, email_id: UUID, *, now: datetime) -> None:
        self.require_active()

        if (address := self._email(email_id)).verified:
            return

        address.verified_at = address.updated_at = self.updated_at = now
        self.register_event(EmailVerified(user_id=self.id, email_id=email_id, occurred_on=now))

    def set_primary_email(self, email_id: UUID, *, now: datetime) -> None:
        self.require_active()

        if not (address := self._email(email_id)).verified:
            raise InvalidStateError("A primary email must be verified.")

        if address.is_primary:
            return

        if previous := self.primary_email:
            previous.is_primary = False
            previous.updated_at = now

        address.is_primary = True
        address.updated_at = self.updated_at = now

        self.register_event(PrimaryEmailChanged(user_id=self.id, email_id=email_id, occurred_on=now))

    def remove_email(self, email_id: UUID, *, now: datetime) -> None:
        self.require_active()
        self._email(email_id)
        self.emails = tuple(address for address in self.emails if address.id != email_id)
        self.updated_at = now
        self.register_event(EmailRemoved(user_id=self.id, email_id=email_id, occurred_on=now))

    def _email(self, email_id: UUID) -> EmailAddress:
        if (address := next((email for email in self.emails if email.id == email_id), None)) is None:
            raise InvalidStateError("The user does not have the requested email address.")
        return address
