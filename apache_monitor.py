"""Punto de entrada para la primera etapa del monitor de Apache."""

import argparse
from pathlib import Path

from alert_rules import ERROR_WINDOW, find_fifth_5xx
from apache_log_reader import read_access_log


SAMPLE_LOG = Path(__file__).parent / "samples" / "apache_access.log"


def main() -> None:
    parser = argparse.ArgumentParser(description="Monitor básico del log de Apache.")
    parser.add_argument(
        "--log-file",
        type=Path,
        default=SAMPLE_LOG,
        help="ruta del log de acceso (por defecto: muestra ficticia incluida)",
    )
    args = parser.parse_args()

    alert_time = find_fifth_5xx(read_access_log(args.log_file))
    if alert_time is not None:
        print(
            "ALERTA: 5 errores HTTP 5xx en una ventana de "
            f"{int(ERROR_WINDOW.total_seconds())} segundos "
            f"(detectados a las {alert_time.isoformat()})."
        )


if __name__ == "__main__":
    main()
