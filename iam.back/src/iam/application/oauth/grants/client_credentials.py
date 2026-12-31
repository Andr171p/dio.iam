from src.iam.application.oauth.dtos import ClientCredentialsRequest, TokenResponse
from src.iam.domain.oauth.models import Client


async def issue_client_token(request: ClientCredentialsRequest, client: Client) -> TokenResponse:
    """Выпускает access токен для аутентифицированного клиента."""
    raise NotImplementedError
