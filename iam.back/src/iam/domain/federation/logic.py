from datetime import datetime
from uuid import UUID

from .models import Connection, ExternalIdentity


def link_identity(*, user_id: UUID, connection: Connection, subject: str, now: datetime) -> ExternalIdentity:
    connection.require_enabled()
    return ExternalIdentity(
        user_id=user_id,
        connection_id=connection.id,
        subject=subject,
        linked_at=now,
        created_at=now,
        updated_at=now,
    )
