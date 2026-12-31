from typing import Self

from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from ddf.domain.exceptions import InvariantViolationError


@dataclass(frozen=True, slots=True)
class SessionLifetime:
    """Активность продлевает только срок бездействия."""

    last_seen_at: datetime
    expires_at: datetime
    idle_expires_at: datetime

    def __post_init__(self) -> None:
        if any(ttl.utcoffset() is None for ttl in (self.last_seen_at, self.expires_at, self.idle_expires_at)):
            raise InvariantViolationError("Session timestamps must include a time zone.")

        if not self.last_seen_at < self.idle_expires_at <= self.expires_at:
            raise InvariantViolationError("Invalid session lifetime.")

    def active(self, now: datetime) -> bool:
        return self.last_seen_at <= now < self.idle_expires_at

    def touch(self, now: datetime, idle_timeout: timedelta) -> Self:
        if not self.active(now):
            raise InvariantViolationError("Cannot extend an inactive session.")

        return replace(
            self,
            last_seen_at=now,
            idle_expires_at=min(self.expires_at, now + idle_timeout),
        )
