from typing import ClassVar

from dataclasses import dataclass
from uuid import UUID

from ddf.domain.events import Event


@dataclass(frozen=True, kw_only=True)
class PasswordChanged(Event):
    event_type: ClassVar[str] = "iam.password.changed"

    user_id: UUID


@dataclass(frozen=True, kw_only=True)
class TotpActivated(Event):
    event_type: ClassVar[str] = "iam.totp.activated"

    user_id: UUID
    totp_id: UUID


@dataclass(frozen=True, kw_only=True)
class RecoveryCodeUsed(Event):
    event_type: ClassVar[str] = "iam.recovery_code.used"

    user_id: UUID
    batch_id: UUID
