"""Compatibility shim: secret detection now lives in :mod:`sast.secrets`."""
from ..secrets.scanner import entropy, is_credential_name, mask  # noqa: F401
