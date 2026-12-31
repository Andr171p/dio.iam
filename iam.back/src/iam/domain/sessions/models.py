from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID

from ddf.domain.exceptions import InvariantViolationError
from ddf.domain.models import AggregateRoot
from ddf.domain.vo import SecretHash

from src.iam.domain.authentication import AttemptStatus, Authentication, AuthMethod, LoginAttempt, LoginIntent

from .events import SessionRevoked
from .vo import SessionLifetime


def _personal_login(auth: Authentication) -> bool:
    return (
        auth.organization_id is None
        and auth.method in {AuthMethod.PASSWORD, AuthMethod.PASSKEY, AuthMethod.FEDERATED}
    )


@dataclass(kw_only=True, eq=False)
class Session(AggregateRoot):
    """SSO одного пользователя. Рабочий контекст выбирается отдельно для каждого grant."""

    user_id: UUID
    secret_hash: SecretHash = field(repr=False)
    lifetime: SessionLifetime
    authentications: tuple[Authentication, ...]
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        self._validate(self.authentications, self.lifetime.last_seen_at)
        if not any(_personal_login(auth) for auth in self.authentications):
            raise InvariantViolationError("A personal sign-in is required to establish SSO.")

    def _validate(self, facts: tuple[Authentication, ...], now: datetime) -> None:
        if not facts or any(auth.user_id != self.user_id or auth.authenticated_at > now for auth in facts):
            raise InvariantViolationError("Invalid authentication for this session.")

    @property
    def authenticated_at(self) -> datetime:
        """Последний личный вход. Корпоративный SSO не продлевает его свежесть."""

        return max(auth.authenticated_at for auth in self.authentications if _personal_login(auth))

    def active(self, now: datetime) -> bool:
        return not self.is_deleted and self.revoked_at is None and self.lifetime.active(now)

    def touch(self, now: datetime, idle_timeout: timedelta) -> None:
        if not self.active(now):
            raise InvariantViolationError("Authentication session is not active.")

        self.lifetime = self.lifetime.touch(now, idle_timeout)
        self.updated_at = now

    def reauthenticate(
        self,
        attempt: LoginAttempt,
        *,
        secret_hash: SecretHash,
        now: datetime,
        idle_timeout: timedelta,
    ) -> None:
        """Сохраняет новые подтверждения и меняет секрет без продления абсолютного срока."""

        if (
            attempt.intent != LoginIntent.REAUTHENTICATE
            or attempt.user_id != self.user_id
            or attempt.session_id != self.id
            or attempt.status != AttemptStatus.COMPLETED
            or not attempt.created_at <= now < attempt.expires_at
        ):
            raise InvariantViolationError("Expected reauthentication for this session.")

        authentications = attempt.authentications
        self._validate(authentications, now)

        if secret_hash.matches(self.secret_hash):
            raise InvariantViolationError("Reauthentication requires a new session secret.")

        if any(auth in self.authentications for auth in authentications):
            raise InvariantViolationError("Authentication already recorded.")

        self.touch(now, idle_timeout)
        self.authentications += authentications
        self.secret_hash = secret_hash

    def revoke(self, now: datetime) -> None:
        if self.revoked_at is not None:
            return

        if now.utcoffset() is None or now < self.lifetime.last_seen_at:
            raise InvariantViolationError("Invalid session revocation time.")

        self.revoked_at = now
        self.updated_at = now
        self.register_event(SessionRevoked(session_id=self.id, user_id=self.user_id, occurred_on=now))
