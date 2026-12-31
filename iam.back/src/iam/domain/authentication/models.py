from typing import Self

from dataclasses import dataclass, field, replace
from datetime import datetime
from hmac import compare_digest
from uuid import UUID

from ddf.domain.exceptions import InvalidStateError, InvariantViolationError

from .types import AttemptStatus, AuthMethod, LoginIntent


@dataclass(frozen=True, slots=True, kw_only=True)
class Authentication:
    """Факт проверки. Для IdP время и уровень подтверждает доверенный адаптер."""

    user_id: UUID
    method: AuthMethod
    authenticated_at: datetime
    connection_id: UUID | None = None
    organization_id: UUID | None = None
    attempt_id: UUID | None = None
    user_verified: bool = False
    assurance: str | None = None
    mfa_verified: bool = False

    def __post_init__(self) -> None:
        if self.authenticated_at.utcoffset() is None:
            raise InvariantViolationError("Authentication time must be timezone-aware.")

        if (self.method == AuthMethod.FEDERATED) != (self.connection_id is not None):
            raise InvariantViolationError("Only federated authentication requires a connection.")

        if self.user_verified and self.method != AuthMethod.PASSKEY:
            raise InvariantViolationError("User verification applies only to passkeys.")

        if self.mfa_verified and self.method != AuthMethod.FEDERATED:
            raise InvariantViolationError("External MFA requires a trusted provider.")


@dataclass(frozen=True, slots=True, kw_only=True)
class Challenge:
    """Одноразовая проверка фактора внутри конкретной попытки."""

    id: UUID
    attempt_id: UUID
    method: AuthMethod
    expires_at: datetime
    attempts_left: int
    connection_id: UUID | None = None

    def __post_init__(self) -> None:
        if self.attempts_left < 1 or self.expires_at.utcoffset() is None:
            raise InvariantViolationError("Invalid challenge limits.")

        if (self.method == AuthMethod.FEDERATED) != (self.connection_id is not None):
            raise InvariantViolationError("Only federated challenges require a connection.")


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginAttempt:
    """Временное состояние. Хранилище атомарно заменяет снимок по версии."""

    id: UUID

    authorization_id: UUID | None = None
    organization_id: UUID | None = None
    user_id: UUID | None = None
    session_id: UUID | None = None

    intent: LoginIntent
    browser_binding: bytes = field(repr=False)

    authentications: tuple[Authentication, ...] = ()
    challenge: Challenge | None = None

    status: AttemptStatus = AttemptStatus.STARTED
    version: int = 0

    created_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        if not self.browser_binding:
            raise InvariantViolationError("Missing browser binding.")

        if self.created_at.utcoffset() is None or self.expires_at.utcoffset() is None:
            raise InvariantViolationError("Attempt times must be timezone-aware.")

        if self.expires_at <= self.created_at:
            raise InvariantViolationError("Invalid attempt lifetime.")

        if self.intent != LoginIntent.SIGN_IN and (self.user_id is None or self.session_id is None):
            raise InvariantViolationError("An existing account and session are required.")

        if self.intent == LoginIntent.LINK and self.authorization_id is not None:
            raise InvariantViolationError("Linking an identity cannot authorize a client.")

        if self.intent == LoginIntent.SIGN_IN and self.session_id is not None:
            raise InvariantViolationError("Use reauthentication for an existing session.")

    def _advance(self, status: AttemptStatus, now: datetime, **changes) -> Self:
        if not self.created_at <= now < self.expires_at:
            raise InvalidStateError("Login attempt is outside its lifetime.")

        if self.status in {AttemptStatus.COMPLETED, AttemptStatus.FAILED, AttemptStatus.CANCELLED}:
            raise InvalidStateError("Login attempt has ended.")

        return replace(self, status=status, version=self.version + 1, **changes)

    def matches_browser(self, binding: bytes) -> bool:
        return compare_digest(self.browser_binding, binding)

    def identify(self, user_id: UUID, now: datetime) -> Self:
        if self.status != AttemptStatus.STARTED or self.user_id not in (None, user_id):
            raise InvalidStateError("Cannot change the expected user.")

        return self._advance(AttemptStatus.IDENTIFIED, now, user_id=user_id)

    def request_challenge(self, challenge: Challenge, now: datetime) -> Self:
        if self.challenge is not None or challenge.attempt_id != self.id:
            raise InvalidStateError("Unexpected challenge.")

        if not now < challenge.expires_at <= self.expires_at:
            raise InvariantViolationError("Challenge must expire within the login attempt.")

        return self._advance(AttemptStatus.CHALLENGE_REQUIRED, now, challenge=challenge)

    def _pending(self, challenge_id: UUID, now: datetime) -> Challenge:
        challenge = self.challenge
        if challenge is None or challenge.id != challenge_id or now >= challenge.expires_at:
            raise InvalidStateError("Unknown or expired challenge.")

        return challenge

    def reject_challenge(self, challenge_id: UUID, now: datetime) -> Self:
        challenge = self._pending(challenge_id, now)
        if challenge.attempts_left == 1:
            return self._advance(AttemptStatus.FAILED, now, challenge=None)

        remaining = replace(challenge, attempts_left=challenge.attempts_left - 1)
        return self._advance(AttemptStatus.CHALLENGE_REQUIRED, now, challenge=remaining)

    def verify_challenge(self, challenge_id: UUID, fact: Authentication, now: datetime) -> Self:
        """Принять проверенный адаптером результат и погасить текущий challenge."""

        challenge = self._pending(challenge_id, now)

        if (
            fact.attempt_id != self.id
            or fact.method != challenge.method
            or fact.connection_id != challenge.connection_id
            or fact.authenticated_at > now
            or self.user_id not in (None, fact.user_id)
            or fact.organization_id not in (None, self.organization_id)
        ):
            raise InvariantViolationError("Authentication does not match the challenge.")

        return self._advance(
            AttemptStatus.VERIFIED,
            now,
            user_id=fact.user_id,
            authentications=(*self.authentications, fact),
            challenge=None,
        )

    def complete(self, now: datetime) -> Self:
        """Вызывать после успешной проверки политики и актуальности исходной сессии."""

        if self.status != AttemptStatus.VERIFIED or not self.authentications or self.challenge is not None:
            raise InvalidStateError("Login attempt is not verified.")

        return self._advance(AttemptStatus.COMPLETED, now)

    def cancel(self, now: datetime) -> Self:
        return self._advance(AttemptStatus.CANCELLED, now, challenge=None)
