"""Masking secrets for display. Raw secrets never reach the report."""

from __future__ import annotations

_MAX_STARS = 20


def mask_secret(secret: str, full: bool = False) -> str:
    """Return a display-safe version of ``secret``.

    * ``full=True`` (passwords): every character hidden, length capped at 16.
    * shorter than 12 chars: every character hidden.
    * 12-23 chars: the first 4 chars kept (usually a vendor prefix such as
      ``AKIA``), the rest hidden.
    * 24+ chars: first 4 and last 4 kept, the middle hidden.
    """
    n = len(secret)
    if full:
        return "*" * min(n, 16)
    if n < 12:
        return "*" * n
    if n < 24:
        return secret[:4] + "*" * min(n - 4, _MAX_STARS)
    return secret[:4] + "*" * min(n - 8, _MAX_STARS) + secret[-4:]
