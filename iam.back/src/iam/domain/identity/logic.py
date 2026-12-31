from datetime import datetime

from ddf.domain.exceptions import InvariantViolationError
from ddf.domain.vo import Username

from .events import UserRegistered
from .models import User
from .types import UserStatus


def validate_user(user: User) -> None:
    """Проверяет внутренние инварианты модели ``User``.

    Можно вызывать не только при создании объекта.
    """

    if user.is_deleted != (user.status == UserStatus.DELETED):
        raise InvariantViolationError("User deletion time and status must agree.")

    if any(address.user_id != user.id or address.is_deleted for address in user.emails):
        raise InvariantViolationError("Only current email addresses of this user are allowed.")

    ids = {address.id for address in user.emails}
    addresses = {address.email for address in user.emails}

    if len(ids) != len(user.emails) or len(addresses) != len(user.emails):
        raise InvariantViolationError("Duplicate email address.")

    if sum(address.is_primary for address in user.emails) > 1:
        raise InvariantViolationError("Only one primary email is allowed.")


def register_user(
    *,
    now: datetime,
    username: Username | None = None,
    display_name: str | None = None,
) -> User:
    """Регистрирует нового пользователя и регистрирует событие ``UserRegistered``."""

    user = User(username=username, display_name=display_name, created_at=now, updated_at=now)
    validate_user(user)
    user.register_event(UserRegistered(user_id=user.id, occurred_on=now))
    return user


__all__ = ["register_user", "validate_user"]
