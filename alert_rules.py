"""Reglas de detección de alertas del monitor."""

from collections import deque
from datetime import datetime, timedelta
from typing import Iterable

from apache_log_reader import AccessLogEntry


ERROR_WINDOW = timedelta(seconds=60)
ERROR_THRESHOLD = 5


def find_fifth_5xx(
    entries: Iterable[AccessLogEntry],
    window: timedelta = ERROR_WINDOW,
) -> datetime | None:
    """Devuelve cuándo se alcanza el quinto 5xx dentro de la ventana."""
    error_times = sorted(
        entry.timestamp for entry in entries if 500 <= entry.status_code <= 599
    )
    recent_errors: deque[datetime] = deque()

    for timestamp in error_times:
        while recent_errors and timestamp - recent_errors[0] > window:
            recent_errors.popleft()
        recent_errors.append(timestamp)
        if len(recent_errors) == ERROR_THRESHOLD:
            return timestamp

    return None
