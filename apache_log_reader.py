"""Lectura y parsing de entradas del log de acceso de Apache."""

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator


_ACCESS_LOG_PATTERN = re.compile(
    r'^\S+ \S+ \S+ \[([^\]]+)\] ".*?" (\d{3}) (?:\d+|-)(?:\s|$)'
)
_TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(frozen=True)
class AccessLogEntry:
    timestamp: datetime
    status_code: int


def parse_access_line(line: str) -> AccessLogEntry | None:
    """Parsea una entrada de formato combinado; devuelve None si no es válida."""
    match = _ACCESS_LOG_PATTERN.match(line)
    if match is None:
        return None

    try:
        timestamp = datetime.strptime(match.group(1), _TIMESTAMP_FORMAT)
    except ValueError:
        return None

    return AccessLogEntry(timestamp, int(match.group(2)))


def read_access_log(path: str | Path) -> Iterator[AccessLogEntry]:
    """Lee las entradas válidas de un log, ignorando líneas mal formadas."""
    with Path(path).open(encoding="utf-8") as log_file:
        for line in log_file:
            entry = parse_access_line(line)
            if entry is not None:
                yield entry
