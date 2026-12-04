"""Cliente de consola para consultar eventos del servidor local."""

import argparse
import json
import socket
import sys

from event_server import DEFAULT_EVENT_LIMIT, HOST, MAX_EVENTS, PORT


MAX_RESPONSE_BYTES = 1_048_576


def _read_line(connection: socket.socket) -> bytes:
    """Lee una respuesta completa, aunque llegue en varios fragmentos."""
    buffer = bytearray()
    while True:
        chunk = connection.recv(4096)
        if not chunk:
            raise ValueError("El servidor cerró la conexión antes de responder.")

        newline_index = chunk.find(b"\n")
        if newline_index >= 0:
            buffer.extend(chunk[:newline_index])
            if len(buffer) > MAX_RESPONSE_BYTES:
                raise ValueError("La respuesta del servidor supera el tamaño permitido.")
            return bytes(buffer)

        buffer.extend(chunk)
        if len(buffer) > MAX_RESPONSE_BYTES:
            raise ValueError("La respuesta del servidor supera el tamaño permitido.")


def request_recent_events(
    limit: int = DEFAULT_EVENT_LIMIT,
    timeout: float = 3.0,
    port: int = PORT,
) -> dict[str, object]:
    request = json.dumps({"action": "recent_events", "limit": limit}).encode("utf-8")
    with socket.create_connection((HOST, port), timeout=timeout) as connection:
        connection.settimeout(timeout)
        connection.sendall(request + b"\n")
        response_line = _read_line(connection)

    try:
        response = json.loads(response_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("El servidor envió una respuesta JSON inválida.") from error

    if not isinstance(response, dict):
        raise ValueError("La respuesta del servidor debe ser un objeto JSON.")
    if response.get("ok") is not True:
        message = response.get("error")
        if not isinstance(message, str):
            message = "El servidor rechazó la solicitud."
        raise ValueError(message)
    if not isinstance(response.get("events"), list):
        raise ValueError("La respuesta del servidor no contiene una lista de eventos.")
    if not isinstance(response.get("alerts"), list):
        raise ValueError("La respuesta del servidor no contiene una lista de alertas.")
    return response


def _positive_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("debe ser un entero") from error
    if not 1 <= limit <= MAX_EVENTS:
        raise argparse.ArgumentTypeError(f"debe estar entre 1 y {MAX_EVENTS}")
    return limit


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Consulta eventos recientes del monitor local."
    )
    parser.add_argument(
        "--limit",
        type=_positive_limit,
        default=DEFAULT_EVENT_LIMIT,
        help=f"número de eventos, entre 1 y {MAX_EVENTS}",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="tiempo máximo de espera en segundos",
    )
    parser.add_argument("--port", type=int, default=PORT, help="puerto TCP del servidor")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout debe ser mayor que cero.")
    if not 1 <= args.port <= 65535:
        parser.error("--port debe estar entre 1 y 65535.")

    try:
        response = request_recent_events(args.limit, args.timeout, args.port)
    except TimeoutError:
        print("Error: se agotó el tiempo de espera del servidor.", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(json.dumps(response, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
