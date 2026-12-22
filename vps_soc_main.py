import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    from vps_log_generator import generate_mock_ssh_logs, generate_mock_nginx_logs
except ImportError as error:
    raise SystemExit("Не удалось импортировать vps_log_generator.py") from error

try:
    import vps_soc_analyzer as analyzer
except ImportError as error:
    raise SystemExit("Не удалось импортировать vps_soc_analyzer.py") from error


def run_pipeline():
    print("=" * 60)
    print("ЗАПУСК КОНВЕЙЕРА МИНИ-SOC НА VPS")
    print("=" * 60)

    ssh_logs = generate_mock_ssh_logs(num_lines=100)
    nginx_logs = generate_mock_nginx_logs(num_lines=50)

    ssh_log_path = "mock_auth.log"
    nginx_log_path = "mock_nginx_access.log"

    with open(ssh_log_path, "w", encoding="utf-8") as file:
        file.writelines(line + "\n" for line in ssh_logs)

    with open(nginx_log_path, "w", encoding="utf-8") as file:
        file.writelines(line + "\n" for line in nginx_logs)

    with open(ssh_log_path, "r", encoding="utf-8") as file:
        ssh_logs = file.readlines()

    ip_attempts = analyzer.group_by_ip(ssh_logs)
    brute_force_alerts = analyzer.detect_brute_force(ip_attempts, threshold=5)
    print(f"Обнаружено brute-force IP: {brute_force_alerts}")

    with open(nginx_log_path, "r", encoding="utf-8") as file:
        nginx_logs = file.readlines()

    web_alerts_count = sum(
        analyzer.detect_suspicious_paths(line) for line in nginx_logs
    )
    print(f"Подозрительных веб-запросов: {web_alerts_count}")

    risk = analyzer.calculate_risk_score(
        len(brute_force_alerts), web_alerts_count
    )
    print(f"Уровень риска VPS: {risk}")

    config_path = "vps_secure_config.conf"

    with open(config_path, "w", encoding="utf-8") as file:
        file.write("PermitRootLogin no\nPasswordAuthentication no\n")

    original_hash = analyzer.get_file_hash(config_path)

    with open(config_path, "a", encoding="utf-8") as file:
        file.write("PermitRootLogin yes\n")

    modified_hash = analyzer.get_file_hash(config_path)
    print(f"Целостность конфигурации нарушена: {original_hash != modified_hash}")

    for port in (22, 80, 443, 8080):
        status = "ОТКРЫТ" if analyzer.is_port_open("127.0.0.1", port) else "ЗАКРЫТ"
        print(f"Порт {port}: {status}")

    for path in (ssh_log_path, nginx_log_path, config_path):
        if os.path.exists(path):
            os.remove(path)

    print("КОНВЕЙЕР ЗАВЕРШИЛ РАБОТУ.")


if __name__ == "__main__":
    run_pipeline()
