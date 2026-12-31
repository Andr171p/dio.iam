"""Правила выдачи и ротации. Репозиторий блокирует записи до фиксации UoW."""

import re
from datetime import datetime
from hmac import compare_digest

from ddf.domain.exceptions import InvalidStateError, InvariantViolationError
from ddf.domain.vo import SecretHash

from src.iam.domain.sessions import Session

from .events import RefreshTokenReused
from .exceptions import CodeAlreadyUsedError
from .models import AuthorizationCode, AuthorizationRequest, Client, Consent, Grant, RefreshToken
from .types import ClientAuthMethod, ClientKind, GrantType
from .vo import Access, GrantMember


def validate_client(client: Client) -> None:
    if not client.client_id.strip() or not client.name.strip() or not client.grant_types:
        raise InvariantViolationError("Client identity and grant types are required.")

    if not client.allowed_resources or any(not item.strip() for item in client.allowed_resources):
        raise InvariantViolationError("Client requires a resource.")

    if any(not scope or any(c.isspace() for c in scope) for scope in client.allowed_scopes):
        raise InvariantViolationError("Invalid scope name.")

    _validate_grant_types(client)


def _validate_grant_types(client: Client) -> None:
    public = client.kind == ClientKind.PUBLIC

    if client.kind not in ClientKind or client.auth_method not in ClientAuthMethod:
        raise InvariantViolationError("Unknown client kind or authentication method.")

    if any(kind not in GrantType for kind in client.grant_types):
        raise InvariantViolationError("Unknown grant type.")

    if public != (client.auth_method == ClientAuthMethod.NONE):
        raise InvariantViolationError("Client authentication method does not match client kind.")

    if public and GrantType.CLIENT_CREDENTIALS in client.grant_types:
        raise InvariantViolationError("Client credentials require a confidential client.")

    code_flow = GrantType.AUTHORIZATION_CODE in client.grant_types
    if code_flow and not client.redirect_uris:
        raise InvariantViolationError("Code flow requires registered redirect URIs.")

    if any(not uri.strip() or "#" in uri for uri in client.redirect_uris):
        raise InvariantViolationError("Invalid redirect URI.")

    if GrantType.REFRESH_TOKEN in client.grant_types and not code_flow:
        raise InvariantViolationError("Only user grants support refresh tokens.")


def validate_request(client: Client, request: AuthorizationRequest, *, now: datetime) -> None:
    """Сравниваем исходную строку redirect URI без нормализации."""

    validate_client(client)
    client.require_access(GrantType.AUTHORIZATION_CODE, request.resource, request.scopes)

    if request.client_id != client.client_id or request.redirect_uri not in client.redirect_uris:
        raise InvalidStateError("Client or redirect URI mismatch.")

    if now >= request.expires_at:
        raise InvalidStateError("Authorization request expired.")

    challenge = request.code_challenge
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge):
        raise InvariantViolationError("Expected an S256 code challenge.")

    if "openid" in request.scopes and not (request.state and request.nonce):
        raise InvariantViolationError("DIOS OpenID Connect requires state and nonce.")


def issue_code(
    client: Client,
    request: AuthorizationRequest,
    consent: Consent,
    *,
    session: Session,
    member: GrantMember | None,
    scopes: frozenset[str],
    secret: SecretHash,
    expires_at: datetime,
    now: datetime,
) -> AuthorizationCode:
    """После проверки сессии, политики входа и выбора контекста в application."""

    validate_request(client, request, now=now)

    if not session.active(now):
        raise InvalidStateError("Inactive session.")

    if (
        request.organization_id is not None
        and (member is None or member.organization_id != request.organization_id)
    ):
        raise InvalidStateError("Requested organization does not match membership.")

    if not scopes <= request.scopes or ("openid" in request.scopes and "openid" not in scopes):
        raise InvalidStateError("Invalid scope selection.")

    access = Access(
        user_id=session.user_id,
        client_id=client.client_id,
        resource=request.resource,
        scopes=scopes,
        member=member,
    )

    if not consent.covers(access):
        raise InvalidStateError("Consent does not cover this access.")

    if expires_at <= now:
        raise InvariantViolationError("Code must expire in the future.")

    return AuthorizationCode(
        request_id=request.id,
        session_id=session.id,
        access=access,
        consent_id=consent.id,
        secret=secret,
        redirect_uri=request.redirect_uri,
        code_challenge=request.code_challenge,
        nonce=request.nonce,
        expires_at=expires_at,
        created_at=now,
        updated_at=now,
    )


def _require_access(
    client: Client,
    consent: Consent,
    source: AuthorizationCode | Grant,
    kind: GrantType,
    session: Session,
    now: datetime,
) -> None:
    access = source.access
    validate_client(client)

    if session.id != source.session_id or session.user_id != access.user_id or not session.active(now):
        raise InvalidStateError("Inactive or unrelated session.")

    if client.client_id != access.client_id or consent.id != source.consent_id or not consent.covers(access):
        raise InvalidStateError("Client or consent does not match.")

    client.require_access(kind, access.resource, access.scopes)


def exchange_code(
    code: AuthorizationCode,
    client: Client,
    consent: Consent,
    *,
    session: Session,
    digest: SecretHash,
    redirect_uri: str,
    derived_challenge: str,
    expires_at: datetime,
    now: datetime,
) -> Grant:
    """derived_challenge рассчитывает сервер из предъявленного verifier."""
    _require_access(client, consent, code, GrantType.AUTHORIZATION_CODE, session, now)
    if (
        code.is_deleted
        or not code.secret.matches(digest)
        or code.redirect_uri != redirect_uri
        or redirect_uri not in client.redirect_uris
        or not derived_challenge.isascii()
        or not compare_digest(code.code_challenge, derived_challenge)
    ):
        raise InvalidStateError("Invalid authorization code.")
    if code.used_at is not None:
        raise CodeAlreadyUsedError("Authorization code already redeemed.")
    if not code.created_at <= now < code.expires_at:
        raise InvalidStateError("Inactive authorization code.")
    if expires_at <= now:
        raise InvariantViolationError("Grant must expire in the future.")
    grant = Grant(
        code_id=code.id,
        session_id=code.session_id,
        consent_id=code.consent_id,
        access=code.access,
        expires_at=expires_at,
        created_at=now,
        updated_at=now,
    )
    code.used_at = code.updated_at = now
    return grant


def _new_token(grant: Grant, secret: SecretHash, expires_at: datetime, now: datetime) -> RefreshToken:
    if not now < expires_at <= grant.expires_at:
        raise InvariantViolationError("Refresh token lifetime must fit within the grant.")
    token = RefreshToken(
        grant_id=grant.id, secret=secret, expires_at=expires_at, created_at=now, updated_at=now
    )
    grant.current_token_id = token.id
    grant.updated_at = now
    return token


def issue_refresh_token(
    grant: Grant,
    client: Client,
    consent: Consent,
    *,
    session: Session,
    secret: SecretHash,
    expires_at: datetime,
    now: datetime,
) -> RefreshToken:
    _require_access(client, consent, grant, GrantType.REFRESH_TOKEN, session, now)
    if not grant.active(now) or grant.current_token_id is not None:
        raise InvalidStateError("Cannot start a refresh family for this grant.")
    return _new_token(grant, secret, expires_at, now)


def rotate_refresh_token(
    grant: Grant,
    token: RefreshToken,
    client: Client,
    consent: Consent,
    *,
    session: Session,
    digest: SecretHash,
    new_secret: SecretHash,
    expires_at: datetime,
    now: datetime,
) -> RefreshToken | None:
    """При повторном использовании возвращает None. Зафиксировать отзыв до ответа ``invalid_grant``."""

    _require_access(client, consent, grant, GrantType.REFRESH_TOKEN, session, now)

    if not grant.active(now) or token.grant_id != grant.id or not token.secret.matches(digest):
        raise InvalidStateError("Invalid refresh token.")

    if token.used_at is not None:
        grant.revoke(now=now)
        grant.register_event(RefreshTokenReused(grant_id=grant.id, token_id=token.id, occurred_on=now))
        return None

    if (
        token.id != grant.current_token_id
        or token.is_deleted
        or token.revoked_at is not None
        or not token.created_at <= now < token.expires_at
    ):
        raise InvalidStateError("Inactive refresh token.")

    if token.secret.matches(new_secret):
        raise InvariantViolationError("Rotation requires a new token.")

    successor = _new_token(grant, new_secret, expires_at, now)
    token.used_at = token.updated_at = now
    return successor
