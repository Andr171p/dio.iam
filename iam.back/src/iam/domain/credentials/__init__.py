"""Локальные способы подтверждения личности."""

from .models import Passkey, Password, RecoveryCode, Totp

__all__ = ["Passkey", "Password", "RecoveryCode", "Totp"]
