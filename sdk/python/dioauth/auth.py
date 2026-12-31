from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True, kw_only=True)
class Member:
    organization_id: UUID
    membership_id: UUID


@dataclass(frozen=True, slots=True, kw_only=True)
class User:
    id: UUID
    client_id: str
    scopes: frozenset[str]
    member: Member | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Service:
    id: UUID
    client_id: str
    scopes: frozenset[str]


@dataclass(frozen=True, slots=True, kw_only=True)
class Bot:
    id: UUID
    client_id: str
    scopes: frozenset[str]
    organization_id: UUID
    installation_id: UUID


type Auth = User | Service | Bot
