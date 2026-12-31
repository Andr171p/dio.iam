from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from ddf.domain.exceptions import InvariantViolationError

from .models import Authentication
from .types import AuthMethod


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginPolicy:
    allow_password: bool = True
    allow_passkey: bool = True
    allow_social_login: bool = True

    require_mfa: bool = False
    required_connection_id: UUID | None = None

    max_auth_age: timedelta | None = None

    def __post_init__(self) -> None:
        if self.max_auth_age is not None and self.max_auth_age < timedelta(0):
            raise InvariantViolationError("Negative authentication age limit.")

    def accepts(self, authentication: Authentication, *, organization_id: UUID | None, now: datetime) -> bool:
        if authentication.organization_id not in (None, organization_id) or authentication.authenticated_at > now:
            return False

        if self.max_auth_age is not None and now - authentication.authenticated_at > self.max_auth_age:
            return False

        # noinspection PyUnreachableCode
        match authentication.method:
            case AuthMethod.PASSWORD:
                return self.allow_password

            case AuthMethod.PASSKEY:
                return self.allow_passkey

            case AuthMethod.TOTP:
                return True

            case AuthMethod.FEDERATED:
                return (
                    authentication.organization_id is None and self.allow_social_login
                    if self.required_connection_id is None
                    else authentication.organization_id is not None and authentication.connection_id == self.required_connection_id
                )

            case _:
                return False


@dataclass(frozen=True, slots=True)
class Allowed:
    pass


@dataclass(frozen=True, slots=True)
class LoginRequired:
    connection_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class ChallengeRequired:
    methods: frozenset[AuthMethod]


@dataclass(frozen=True, slots=True)
class Denied:
    reason: str


type LoginDecision = Allowed | LoginRequired | ChallengeRequired | Denied


def combine_policies(*policies: LoginPolicy) -> LoginPolicy | Denied:
    """Применить наиболее строгие ограничения всех участников запроса."""

    required = {policy.required_connection_id for policy in policies if policy.required_connection_id is not None}

    if len(required) > 1:
        return Denied("conflicting_connections")

    ages = [policy.max_auth_age for policy in policies if policy.max_auth_age is not None]
    return LoginPolicy(
        allow_password=all(policy.allow_password for policy in policies),
        allow_passkey=all(policy.allow_passkey for policy in policies),
        allow_social_login=all(policy.allow_social_login for policy in policies),
        require_mfa=any(policy.require_mfa for policy in policies),
        required_connection_id=next(iter(required), None),
        max_auth_age=min(ages, default=None),
    )


def _satisfies_mfa(policy: LoginPolicy, authentications: Sequence[Authentication]) -> bool:
    # Учитываем только подтверждённое доверенным IdP MFA или passkey с user verification.
    if any(authentication.mfa_verified or authentication.user_verified for authentication in authentications):
        return True

    # Пароль и независимый фактор владения должны относиться к одной попытке.
    if policy.required_connection_id is not None:
        return False

    passwords = {
        authentication.attempt_id
        for authentication in authentications
        if authentication.method == AuthMethod.PASSWORD and authentication.attempt_id is not None
    }
    return any(
        authentication.attempt_id in passwords and authentication.method in {AuthMethod.TOTP, AuthMethod.PASSKEY}
        for authentication in authentications
    )


def evaluate_login(
    policy: LoginPolicy,
    authentications: Sequence[Authentication],
    *,
    user_id: UUID,
    organization_id: UUID | None,
    now: datetime,
) -> LoginDecision:
    """Принимает только действующие подтверждения проверенной сессии или текущей попытки."""

    connection = policy.required_connection_id
    if connection is not None and organization_id is None:
        return Denied("organization_required")

    if not (connection or policy.allow_password or policy.allow_passkey or policy.allow_social_login):
        return Denied("no_login_methods")

    facts = [
        authentication
        for authentication in authentications
        if authentication.user_id == user_id and policy.accepts(authentication, organization_id=organization_id, now=now)
    ]
    methods = {fact.method for fact in facts}

    if connection is not None:
        if AuthMethod.FEDERATED not in methods:
            return LoginRequired(connection)

    elif not methods.intersection({AuthMethod.PASSWORD, AuthMethod.PASSKEY, AuthMethod.FEDERATED}):
        return LoginRequired()

    if not policy.require_mfa or _satisfies_mfa(policy, facts):
        return Allowed()

    options = set()

    if policy.allow_passkey:
        options.add(AuthMethod.PASSKEY)

    if connection is None and AuthMethod.PASSWORD in methods:
        options.add(AuthMethod.TOTP)

    if not options:
        return Denied("mfa_unavailable")

    return ChallengeRequired(frozenset(options))
