import argparse
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import vps_soc_analyzer as analyzer
from vps_log_generator import generate_mock_nginx_logs, generate_mock_ssh_logs


def report_ssh(logs: list[str], threshold: int) -> int:
    attempts = analyzer.aggregate_attacks(logs)
    alerts = analyzer.detect_brute_force(attempts, threshold)
    print(f"[SSH] Адресов с неудачными входами: {len(attempts)}")
    print(f"[SSH] Адресов с {threshold} и более попытками: {len(alerts)}")
    for ip in sorted(alerts, key=attempts.__getitem__, reverse=True):
        print(f"  {ip}: {attempts[ip]} неудачных попыток")
    return len(alerts)


def report_nginx(logs: list[str]) -> int:
    alerts = [line.strip() for line in logs if analyzer.detect_suspicious_paths(line)]
    print(f"[Nginx] Подозрительных запросов: {len(alerts)}")
    for line in alerts:
        print(f"  {line!r}")
    return len(alerts)


def run_pipeline(
    log_path: str | Path,
    nginx_log_path: str | Path | None = None,
    threshold: int = 5,
) -> None:
    """Читает журналы и выводит отчёт. Входные файлы не изменяются."""
    ssh_logs = Path(log_path).read_text(encoding="utf-8", errors="replace").splitlines()
    brute_force_alerts = report_ssh(ssh_logs, threshold)
    web_alerts = 0
    if nginx_log_path is not None:
        nginx_logs = Path(nginx_log_path).read_text(encoding="utf-8", errors="replace").splitlines()
        web_alerts = report_nginx(nginx_logs)
    print(f"Уровень риска: {analyzer.calculate_risk_score(brute_force_alerts, web_alerts)}")


def run_demo(threshold: int) -> None:
    """Проверяет конвейер на учебных данных и доступность локальных служб."""
    with TemporaryDirectory(prefix="mini-soc-") as temp_dir:
        demo = Path(temp_dir)
        ssh_log = demo / "auth.log"
        nginx_log = demo / "access.log"
        ssh_log.write_text("\n".join(generate_mock_ssh_logs(100)), encoding="utf-8")
        nginx_log.write_text("\n".join(generate_mock_nginx_logs(50)), encoding="utf-8")
        run_pipeline(ssh_log, nginx_log, threshold)

        config = demo / "ssh-demo.conf"
        config.write_text("PermitRootLogin no\n", encoding="utf-8")
        original_hash = analyzer.get_file_hash(str(config))
        with config.open("a", encoding="utf-8") as output:
            output.write("PasswordAuthentication no\n")
        modified_hash = analyzer.get_file_hash(str(config))
        print(f"[SHA-256] Изменение учебного файла обнаружено: {original_hash != modified_hash}")

    for port in (22, 80, 443, 8080):
        is_open = analyzer.is_port_open("127.0.0.1", port)
        print(f"[TCP] 127.0.0.1:{port} — {'открыт' if is_open else 'закрыт'}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Mini-SOC: анализ журналов SSH и Nginx")
    parser.add_argument("log_path", type=Path, nargs="?", help="путь к журналу SSH")
    parser.add_argument("--nginx-log", type=Path, help="путь к access.log Nginx")
    parser.add_argument("--threshold", type=int, default=5, help="порог неудачных входов")
    parser.add_argument("--demo", action="store_true", help="использовать учебные данные")
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold должен быть положительным числом")
    if args.demo and (args.log_path is not None or args.nginx_log is not None):
        parser.error("укажите --demo либо журналы для анализа")

    try:
        if args.demo:
            run_demo(args.threshold)
        else:
            ssh_log = args.log_path or Path("/home/student/logs/auth.log")
            run_pipeline(ssh_log, args.nginx_log, args.threshold)
    except OSError as error:
        print(f"Не удалось прочитать или записать файл: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
