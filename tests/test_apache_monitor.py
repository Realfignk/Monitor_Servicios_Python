import unittest
from datetime import datetime

from alert_rules import find_fifth_5xx
from apache_log_reader import AccessLogEntry, parse_access_line


class FindFifth5xxTests(unittest.TestCase):
    def make_entry(self, second: int, status_code: int = 503) -> AccessLogEntry:
        return AccessLogEntry(
            datetime.fromisoformat(f"2026-12-02T10:00:{second:02d}+00:00"),
            status_code,
        )

    def test_four_errors_do_not_alert(self) -> None:
        entries = [self.make_entry(second) for second in (0, 10, 20, 30)]

        self.assertIsNone(find_fifth_5xx(entries))

    def test_five_errors_within_sixty_seconds_alert(self) -> None:
        entries = [self.make_entry(second) for second in (0, 12, 24, 36, 59)]

        self.assertEqual(find_fifth_5xx(entries), entries[-1].timestamp)

    def test_five_errors_outside_sixty_seconds_do_not_alert(self) -> None:
        entries = [self.make_entry(second) for second in (0, 15, 30, 45)]
        entries.append(
            AccessLogEntry(datetime.fromisoformat("2026-12-02T10:01:01+00:00"), 503)
        )

        self.assertIsNone(find_fifth_5xx(entries))

    def test_malformed_line_is_ignored(self) -> None:
        self.assertIsNone(parse_access_line("this is not an Apache access log line"))


if __name__ == "__main__":
    unittest.main()
