"""Whether an exception is the Celery worker's soft time limit."""

from __future__ import annotations


def time_limit_in(exc: BaseException) -> bool:
    """Whether ``exc`` is, or was raised from, the worker's soft time limit: it ends the
    task, never taken for a failed step that the task goes on past
    (a read wraps what it caught, and the pass went on; G05-8, M8:
    handlers inside a notification delivery caught it too)."""
    from celery.exceptions import SoftTimeLimitExceeded

    seen: set[int] = set()
    found: BaseException | None = exc
    while found is not None and id(found) not in seen:
        if isinstance(found, SoftTimeLimitExceeded):
            return True
        seen.add(id(found))
        found = found.__cause__ or found.__context__
    return False
