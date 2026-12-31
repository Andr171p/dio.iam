from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from ddf.domain.models import AggregateRoot
from ddf.domain.vo import Email, FullName, Username

from .vo import SecretHash


@dataclass(kw_only=True)
class User(AggregateRoot):
    """Глобальная учётная запись DIOS ID."""

    email: Email | None = None
    email_verified: bool = False
    username: Username | None = None
    full_name: FullName | None = None
    avatar_asset_id: UUID | None = None
    password_hash: SecretHash | None = None
    is_active: bool = True


@dataclass(kw_only=True)
class FederatedIdentity(AggregateRoot):
    """Идентификатор пользователя в конкретном подключении провайдера."""

    user_id: UUID
    provider: str
    subject: str
    linked_at: datetime
    last_authenticated_at: datetime | None = None
