from fastapi import Request

from src.iam.domain.sessions import Session


async def get_optional_authentication_session(request: Request[...]) -> Session | None: ...
