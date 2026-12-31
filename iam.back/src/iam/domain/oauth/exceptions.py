from ddf.domain.exceptions import InvalidStateError


class CodeAlreadyUsedError(InvalidStateError):
    """По ``code_id`` нужно найти и отозвать выданный grant до возврата ``invalid_grant``."""

    error_code = "authorization_code_already_used"
