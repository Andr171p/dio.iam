from enum import StrEnum


class LoginIntent(StrEnum):
    SIGN_IN = "sign_in"
    REAUTHENTICATE = "reauthenticate"
    LINK = "link"


class AuthMethod(StrEnum):
    PASSWORD = "password"
    PASSKEY = "passkey"
    TOTP = "totp"
    FEDERATED = "federated"
    RECOVERY_CODE = "recovery_code"


class AttemptStatus(StrEnum):
    STARTED = "started"
    IDENTIFIED = "identified"
    CHALLENGE_REQUIRED = "challenge_required"
    VERIFIED = "verified"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
