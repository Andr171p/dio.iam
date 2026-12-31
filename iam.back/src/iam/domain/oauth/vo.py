from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class GrantMember:
    organization_id: UUID
    membership_id: UUID


@dataclass(frozen=True, slots=True, kw_only=True)
class Access:
    """Снимок пользовательского доступа. Личный режим задаётся явно через ``member=None``."""

    user_id: UUID
    client_id: str
    resource: str
    scopes: frozenset[str]
    member: GrantMember | None
