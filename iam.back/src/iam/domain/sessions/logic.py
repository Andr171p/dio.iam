from datetime import datetime, timedelta

from ddf.domain.exceptions import InvariantViolationError
from ddf.domain.vo import SecretHash

from src.iam.domain.authentication import AttemptStatus, LoginAttempt, LoginIntent

from .events import SessionStarted
from .models import Session
from .vo import SessionLifetime


def create_session(
    attempt: LoginAttempt,
    *,
    secret_hash: SecretHash,
    now: datetime,
    absolute_timeout: timedelta,
    idle_timeout: timedelta,
) -> Session:
    """Создаёт сессию после успешного выполнения политики входа."""

    if (
        attempt.intent != LoginIntent.SIGN_IN
        or attempt.user_id is None
        or attempt.status != AttemptStatus.COMPLETED
        or not attempt.created_at <= now < attempt.expires_at
    ):
        raise InvariantViolationError("A completed sign-in is required.")

    session = Session(
        user_id=attempt.user_id,
        secret_hash=secret_hash,
        authentications=attempt.authentications,
        lifetime=SessionLifetime(now, now + absolute_timeout, now + min(absolute_timeout, idle_timeout)),
        created_at=now,
        updated_at=now,
    )
    session.register_event(SessionStarted(session_id=session.id, user_id=session.user_id, occurred_on=now))
    return session
