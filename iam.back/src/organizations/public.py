from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class Member:
    """Ссылка на конкретное членство в организации."""

    organization_id: UUID
    membership_id: UUID
