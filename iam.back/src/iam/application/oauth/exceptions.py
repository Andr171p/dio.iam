from http import HTTPStatus

from ddf.application.exceptions import ApplicationError


class InvalidGrantError(ApplicationError):
    status_code = HTTPStatus.BAD_REQUEST
    error_code = "invalid_grant"
