"""Session-bound, single-use proof for passwordless TOTP enrollment.

A passwordless (OAuth-only) account cannot satisfy the password step-up. After a
completed provider round-trip the callback stores the initiating session id here;
TOTP setup consumes it exactly once.
"""

import secrets

from redis import Redis

TOTP_STEPUP_TTL_SECONDS = 300
TOTP_STEPUP_REDIS_PREFIX = "2fa_stepup:"


def _key(user_id) -> str:
    return f"{TOTP_STEPUP_REDIS_PREFIX}{user_id}"


def grant(redis_client: Redis, user_id, session_id: str) -> None:
    redis_client.setex(_key(user_id), TOTP_STEPUP_TTL_SECONDS, str(session_id))


def consume(redis_client: Redis, user_id, session_id: str) -> bool:
    """Return True once for the bound session; a mismatch consumes nothing."""
    raw = redis_client.get(_key(user_id))
    if not raw or not secrets.compare_digest(str(raw), str(session_id)):
        return False
    redis_client.delete(_key(user_id))
    return True
