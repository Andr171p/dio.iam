"""Состояние локальных способов входа после проверки криптографических доказательств.
Одноразовые действия требуют блокировки записи или условного обновления в репозитории.
"""

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from ddf.domain.exceptions import InvalidStateError, InvariantViolationError
from ddf.domain.models import Entity
from ddf.domain.vo import SecretHash

from .events import PasswordChanged, RecoveryCodeUsed, TotpActivated
from .exceptions import PasskeyCounterError


def _ensure_available(credential: Entity, now: datetime) -> None:
    if credential.is_deleted:
        raise InvalidStateError("Credential has been removed.")

    if now.utcoffset() is None:
        raise InvariantViolationError("Credential operations require an aware timestamp.")


@dataclass(kw_only=True, eq=False)
class Password(Entity):
    user_id: UUID
    secret: SecretHash = field(repr=False)
    changed_at: datetime

    def __post_init__(self) -> None:
        if self.changed_at.utcoffset() is None:
            raise InvariantViolationError("Password change requires an aware timestamp.")

    def change(self, secret: SecretHash, *, now: datetime) -> None:
        _ensure_available(self, now)

        if now < self.changed_at:
            raise InvalidStateError("Password change predates the current password.")

        self.secret = secret
        self.changed_at = self.updated_at = now

        self.register_event(PasswordChanged(user_id=self.user_id, occurred_on=now))

    def rehash(self, secret: SecretHash, *, verified: SecretHash, now: datetime) -> None:
        """Обновление параметров хеширования сохраняет дату смены пароля."""

        _ensure_available(self, now)

        if not verified.matches(self.secret) or now < self.changed_at:
            raise InvalidStateError("Password has changed since verification.")

        self.secret = secret
        self.updated_at = now


@dataclass(kw_only=True, eq=False)
class Passkey(Entity):
    user_id: UUID
    credential_id: bytes = field(repr=False)
    public_key: bytes = field(repr=False)
    name: str
    sign_count: int = 0
    last_used_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.credential_id or not self.public_key or not self.name.strip():
            raise InvariantViolationError("Passkey requires a credential ID, public key and name.")

        if self.sign_count < 0:
            raise InvariantViolationError("Invalid passkey signature counter.")

    def record_use(self, *, sign_count: int, now: datetime) -> None:
        _ensure_available(self, now)

        # Устройства без поддержки счётчика всегда возвращают ноль.
        if (self.sign_count or sign_count) and sign_count <= self.sign_count:
            raise PasskeyCounterError("Passkey signature counter did not advance.")

        self.sign_count = sign_count
        self.last_used_at = self.updated_at = now


@dataclass(kw_only=True, eq=False)
class Totp(Entity):
    user_id: UUID
    encrypted_secret: bytes = field(repr=False)
    verified_at: datetime | None = None
    last_used_step: int | None = None

    def __post_init__(self) -> None:
        if not self.encrypted_secret:
            raise InvariantViolationError("Missing encrypted TOTP secret.")

        if (self.verified_at is None) != (self.last_used_step is None):
            raise InvariantViolationError("TOTP activation must consume the initial step.")

        if self.last_used_step is not None and self.last_used_step < 0:
            raise InvariantViolationError("Invalid TOTP step.")

    def activate(self, *, step: int, now: datetime) -> None:
        if self.verified_at is not None:
            raise InvalidStateError("TOTP is already active.")

        self._consume_step(step, now)
        self.verified_at = now
        self.register_event(TotpActivated(user_id=self.user_id, totp_id=self.id, occurred_on=now))

    def consume(self, *, step: int, now: datetime) -> None:
        if self.verified_at is None:
            raise InvalidStateError("TOTP has not been activated.")

        self._consume_step(step, now)

    def _consume_step(self, step: int, now: datetime) -> None:
        _ensure_available(self, now)

        if step < 0 or (self.last_used_step is not None and step <= self.last_used_step):
            raise InvalidStateError("Invalid or previously used TOTP step.")

        self.last_used_step = step
        self.updated_at = now


@dataclass(kw_only=True, eq=False)
class RecoveryCode(Entity):
    user_id: UUID
    batch_id: UUID
    secret: SecretHash = field(repr=False)
    used_at: datetime | None = None

    def consume(self, *, active_batch_id: UUID, now: datetime) -> None:
        _ensure_available(self, now)

        if self.used_at is not None or self.batch_id != active_batch_id:
            raise InvalidStateError("Recovery code is no longer available.")

        self.used_at = self.updated_at = now
        self.register_event(RecoveryCodeUsed(user_id=self.user_id, batch_id=self.batch_id, occurred_on=now))
