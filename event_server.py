"""Servidor TCP local para consultar eventos recientes del log de Apache."""

import argparse
import json
import logging
import socket
import socketserver
from pathlib import Path
from typing import cast

from alert_rules import find_fifth_5xx
from apache_log_reader import read_access_log


HOST = "127.0.0.1"
PORT = 8765
DEFAULT_LOG_FILE = Path(__file__).parent / "samples" / "apache_access.log"
MAX_REQUEST_BYTES = 4096
MAX_EVENTS = 100
DEFAULT_EVENT_LIMIT = 10
REQUEST_TIMEOUT_SECONDS = 5.0


class EventTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], log_file: Path) -> None:
        self.log_file = log_file
        super().__init__(server_address, EventRequestHandler)


class EventRequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(REQUEST_TIMEOUT_SECONDS)
        try:
            request_line = self.rfile.readline(MAX_REQUEST_BYTES + 1)
        except socket.timeout:
            self._send_error("Tiempo de espera agotado al recibir la solicitud.")
            return

        if len(request_line) > MAX_REQUEST_BYTES:
            self._send_error("La solicitud supera el tamaño máximo permitido.")
            return
        if not request_line.endswith(b"\n"):
            self._send_error("La solicitud debe terminar con un salto de línea.")
            return

        try:
            request = json.loads(request_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_error("La solicitud debe contener JSON válido.")
            return

        if not isinstance(request, dict):
            self._send_error("La solicitud debe ser un objeto JSON.")
            return
        if request.get("action") != "recent_events":
            self._send_error("Acción inválida; se esperaba 'recent_events'.")
            return

        limit = request.get("limit", DEFAULT_EVENT_LIMIT)
        if isinstance(limit, bool) or not isinstance(limit, int):
            self._send_error("El campo 'limit' debe ser un entero.")
            return
        if not 1 <= limit <= MAX_EVENTS:
            self._send_error(f"El campo 'limit' debe estar entre 1 y {MAX_EVENTS}.")
            return

        server = cast(EventTCPServer, self.server)
        try:
            entries = sorted(
                read_access_log(server.log_file), key=lambda entry: entry.timestamp
            )
        except OSError:
            logging.exception("No se pudo leer el log %s", server.log_file)
            self._send_error("No se pudo leer el archivo de log configurado.")
            return

        recent_entries = entries[-limit:]
        alert_time = find_fifth_5xx(entries)
        alerts: list[dict[str, str]] = []
        if alert_time is not None:
            alerts.append(
                {
                    "service": "apache",
                    "timestamp": alert_time.isoformat(),
                    "severity": "high",
                    "message": (
                        "Se detectaron 5 errores HTTP 5xx en una ventana de 60 segundos."
                    ),
                }
            )

        self._send_response(
            {
                "ok": True,
                "alerts": alerts,
                "events": [
                    {
                        "timestamp": entry.timestamp.isoformat(),
                        "status_code": entry.status_code,
                    }
                    for entry in recent_entries
                ],
            }
        )

    def _send_error(self, message: str) -> None:
        self._send_response({"ok": False, "error": message})

    def _send_response(self, response: dict[str, object]) -> None:
        encoded_response = json.dumps(response, ensure_ascii=False).encode("utf-8")
        self.wfile.write(encoded_response + b"\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sirve eventos recientes del log de Apache por TCP local."
    )
    parser.add_argument("--port", type=int, default=PORT, help="puerto TCP")
    parser.add_argument(
        "--log-file",
        type=Path,
        default=DEFAULT_LOG_FILE,
        help="ruta del log de acceso de Apache",
    )
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port debe estar entre 1 y 65535.")

    with EventTCPServer((HOST, args.port), args.log_file) as server:
        print(f"Servidor escuchando en {HOST}:{args.port}; log: {args.log_file}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nServidor detenido.")


if __name__ == "__main__":
    main()
