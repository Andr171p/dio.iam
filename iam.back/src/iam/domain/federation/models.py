from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from ddf.domain.exceptions import InvalidStateError, InvariantViolationError
from ddf.domain.models import AggregateRoot

from src.iam.domain.authentication import Authentication, AuthMethod


@dataclass(kw_only=True, eq=False)
class Connection(AggregateRoot):
    """Проверенная конфигурация провайдера. Смена ``issuer`` требует нового подключения."""

    provider: str
    name: str
    client_id: str
    secret_ref: str = field(repr=False)
    organization_id: UUID | None = None
    issuer: str | None = None
    enabled: bool = False

    def __post_init__(self) -> None:
        if not all(value.strip() for value in (self.provider, self.name, self.client_id, self.secret_ref)):
            raise InvariantViolationError("Incomplete identity provider configuration.")

        if self.provider == "oidc" and (not self.issuer or not self.issuer.strip()):
            raise InvariantViolationError("OIDC requires an issuer.")

        if self.organization_id is not None and self.provider != "oidc":
            raise InvariantViolationError("Organization connections must use OIDC.")

    def require_enabled(self) -> None:
        if self.is_deleted or not self.enabled:
            raise InvalidStateError("Identity provider is unavailable.")


@dataclass(kw_only=True, eq=False)
class ExternalIdentity(AggregateRoot):
    """Связь аккаунта с неизменяемым ``subject`` конкретного подключения."""

    user_id: UUID
    connection_id: UUID
    subject: str = field(repr=False)
    linked_at: datetime
    last_used_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.subject.strip() or self.linked_at.utcoffset() is None:
            raise InvariantViolationError("Invalid external identity.")

    def record_login(
        self,
        connection: Connection,
        *,
        subject: str,
        attempt_id: UUID,
        authenticated_at: datetime,
        now: datetime,
        assurance: str | None = None,
        mfa_verified: bool = False,
    ) -> Authentication:
        """Принимает проверенный результат адаптера. Область доверия задаёт подключение."""

        connection.require_enabled()

        if self.is_deleted or self.connection_id != connection.id or self.subject != subject:
            raise InvalidStateError("External identity does not match the provider response.")

        if now.utcoffset() is None or authenticated_at.utcoffset() is None or authenticated_at > now:
            raise InvariantViolationError("Invalid provider authentication time.")

        authentication = Authentication(
            user_id=self.user_id,
            method=AuthMethod.FEDERATED,
            authenticated_at=authenticated_at,
            connection_id=connection.id,
            organization_id=connection.organization_id,
            attempt_id=attempt_id,
            assurance=assurance,
            mfa_verified=mfa_verified,
        )
        self.last_used_at = self.updated_at = now
        return authentication
