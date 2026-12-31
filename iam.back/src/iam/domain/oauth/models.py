from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from ddf.domain.exceptions import InvalidStateError
from ddf.domain.models import AggregateRoot, Entity
from ddf.domain.vo import SecretHash

from .events import ConsentRevoked, GrantRevoked
from .types import ClientAuthMethod, ClientKind, GrantType
from .vo import Access


@dataclass(kw_only=True, eq=False)
class Client(AggregateRoot):
    client_id: str
    name: str

    kind: ClientKind
    auth_method: ClientAuthMethod

    grant_types: frozenset[GrantType]
    allowed_resources: frozenset[str]
    allowed_scopes: frozenset[str]
    redirect_uris: frozenset[str] = field(default_factory=frozenset)

    enabled: bool = True

    def require_access(self, grant_type: GrantType, resource: str, scopes: frozenset[str]) -> None:
        if self.is_deleted or not self.enabled or grant_type not in self.grant_types:
            raise InvalidStateError("Client cannot use this grant type.")

        if resource not in self.allowed_resources or not scopes <= self.allowed_scopes:
            raise InvalidStateError("Resource or scopes are not allowed for this client.")


@dataclass(kw_only=True, eq=False)
class ClientSecret(Entity):
    """Отдельная запись для каждого ключа позволяет перекрывать периоды действия при ротации."""

    client_id: str
    secret: SecretHash = field(repr=False)
    expires_at: datetime
    revoked_at: datetime | None = None

    def accepts(self, digest: SecretHash, *, now: datetime) -> bool:
        return (
            not self.is_deleted
            and self.revoked_at is None
            and self.created_at <= now < self.expires_at
            and self.secret.matches(digest)
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizationRequest:
    """Проверенные параметры запроса Code Flow. В профиле DIOS допустим только PKCE S256."""

    id: UUID

    client_id: str
    redirect_uri: str
    resource: str
    scopes: frozenset[str]
    code_challenge: str = field(repr=False)
    expires_at: datetime

    state: str | None = field(default=None, repr=False)
    nonce: str | None = field(default=None, repr=False)

    organization_id: UUID | None = None


@dataclass(kw_only=True, eq=False)
class Consent(AggregateRoot):
    access: Access
    revoked_at: datetime | None = None

    def covers(self, access: Access) -> bool:
        return (
            not self.is_deleted
            and self.revoked_at is None
            and self.access.user_id == access.user_id
            and self.access.client_id == access.client_id
            and self.access.resource == access.resource
            and self.access.member == access.member
            and access.scopes <= self.access.scopes
        )

    def revoke(self, *, now: datetime) -> None:
        if self.revoked_at is None:
            self.revoked_at = self.updated_at = now
            self.register_event(ConsentRevoked(consent_id=self.id, occurred_on=now))


@dataclass(kw_only=True, eq=False)
class AuthorizationCode(AggregateRoot):
    request_id: UUID
    session_id: UUID
    consent_id: UUID

    access: Access
    secret: SecretHash = field(repr=False)

    redirect_uri: str
    code_challenge: str = field(repr=False)
    nonce: str | None = field(repr=False)

    expires_at: datetime
    used_at: datetime | None = None


@dataclass(kw_only=True, eq=False)
class Grant(AggregateRoot):
    """Один контекст и одна семья ротации на пользовательский grant."""

    code_id: UUID
    session_id: UUID
    access: Access
    consent_id: UUID

    expires_at: datetime
    current_token_id: UUID | None = None
    revoked_at: datetime | None = None

    def active(self, now: datetime) -> bool:
        return not self.is_deleted and self.revoked_at is None and self.created_at <= now < self.expires_at

    def revoke(self, *, now: datetime) -> None:
        if self.revoked_at is not None:
            return

        self.revoked_at = self.updated_at = now
        self.register_event(GrantRevoked(grant_id=self.id, session_id=self.session_id, occurred_on=now))


@dataclass(kw_only=True, eq=False)
class RefreshToken(Entity):
    grant_id: UUID
    secret: SecretHash = field(repr=False)
    expires_at: datetime
    used_at: datetime | None = None
    revoked_at: datetime | None = None
