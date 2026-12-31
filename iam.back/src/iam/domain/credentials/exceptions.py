from ddf.domain.exceptions import InvalidStateError


class PasskeyCounterError(InvalidStateError):
    """Счётчик требует оценки риска с учётом параллельных запросов."""

    error_code = "passkey_counter_anomaly"
