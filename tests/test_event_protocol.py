import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from event_client import _read_line, request_recent_events
from event_server import EventTCPServer


def access_line(second: int, status_code: int) -> str:
    return (
        f'127.0.0.1 - - [02/Dec/2026:10:00:{second:02d} +0000] '
        f'"GET / HTTP/1.1" {status_code} 123\n'
    )


class EventProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.log_file = Path(self.temporary_directory.name) / "access.log"
        self.log_file.write_text(
            access_line(2, 502) + access_line(0, 200) + access_line(1, 503),
            encoding="utf-8",
        )
        self.server = EventTCPServer(("127.0.0.1", 0), self.log_file)
        self.server_thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.server_thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=2)

    def test_client_receives_latest_events_in_timestamp_order(self) -> None:
        response = request_recent_events(limit=2, port=self.server.server_address[1])

        self.assertTrue(response["ok"])
        self.assertEqual(response["alerts"], [])
        self.assertEqual(
            [event["status_code"] for event in response["events"]],
            [503, 502],
        )

    def test_sample_log_returns_one_fifth_5xx_alert(self) -> None:
        sample_log = Path(__file__).parent.parent / "samples" / "apache_access.log"
        self.log_file.write_text(sample_log.read_text(encoding="utf-8"), encoding="utf-8")

        response = request_recent_events(limit=100, port=self.server.server_address[1])

        self.assertEqual(len(response["alerts"]), 1)
        self.assertEqual(
            response["alerts"][0],
            {
                "service": "apache",
                "timestamp": "2026-12-02T10:00:59+00:00",
                "severity": "high",
                "message": (
                    "Se detectaron 5 errores HTTP 5xx en una ventana de 60 segundos."
                ),
            },
        )

    def test_four_5xx_responses_return_no_alerts(self) -> None:
        self.log_file.write_text(
            "".join(
                access_line(second, status_code)
                for second, status_code in ((0, 503), (12, 502), (24, 500), (48, 504))
            ),
            encoding="utf-8",
        )

        response = request_recent_events(limit=100, port=self.server.server_address[1])

        self.assertEqual(response["alerts"], [])

    def test_invalid_json_gets_clear_error_response(self) -> None:
        response = self._send_request(b"{invalid}\n")

        self.assertFalse(response["ok"])
        self.assertIn("JSON válido", response["error"])

    def test_invalid_action_gets_clear_error_response(self) -> None:
        response = self._send_request(b'{"action":"unknown"}\n')

        self.assertFalse(response["ok"])
        self.assertIn("Acción inválida", response["error"])

    def _send_request(self, request: bytes) -> dict[str, object]:
        with socket.create_connection(self.server.server_address, timeout=1) as client:
            client.sendall(request)
            response = bytearray()
            while b"\n" not in response:
                response.extend(client.recv(4096))
        return json.loads(response.decode("utf-8"))


class ReadLineTests(unittest.TestCase):
    def test_reads_until_newline_across_fragments(self) -> None:
        class FragmentedSocket:
            chunks = iter((b'{"ok":', b'true}\n'))

            def recv(self, size: int) -> bytes:
                return next(self.chunks)[:size]

        response = _read_line(FragmentedSocket())  # type: ignore[arg-type]

        self.assertEqual(response, b'{"ok":true}')


if __name__ == "__main__":
    unittest.main()
