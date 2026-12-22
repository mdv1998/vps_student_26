import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    from vps_log_generator import generate_mock_ssh_logs, generate_mock_nginx_logs
except ImportError:
    print("[!] Не найден файл vps_log_generator.py. Убедитесь, что он лежит в той же папке!")
    sys.exit(1)

try:
    import vps_soc_analyzer as analyzer
except ImportError:
    print("[!] Не найден файл vps_soc_analyzer.py. Переименуйте шаблон или создайте его!")
    sys.exit(1)

def run_pipeline():
    print("=" * 60)
    print("ЗАПУСК КОНВЕЙЕРА (PIPELINE) МИНИ-SOC НА VPS")
    print("=" * 60)
    mock_ssh_lines = generate_mock_ssh_logs(num_lines=100)
    mock_nginx_lines = generate_mock_nginx_logs(num_lines=50)
    ssh_log_path, nginx_log_path = "mock_auth.log", "mock_nginx_access.log"
    with open(ssh_log_path, "w", encoding="utf-8") as f:
        f.writelines([line + "\n" for line in mock_ssh_lines])
    with open(nginx_log_path, "w", encoding="utf-8") as f:
        f.writelines([line + "\n" for line in mock_nginx_lines])
    with open(ssh_log_path, "r", encoding="utf-8") as f:
        ssh_logs = f.readlines()
    ip_attempts = analyzer.group_by_ip(ssh_logs)
    bf_alerts = analyzer.detect_brute_force(ip_attempts, threshold=5)
    print(f"Обнаружено brute-force IP: {bf_alerts}")
    with open(nginx_log_path, "r", encoding="utf-8") as f:
        nginx_logs = f.readlines()
    web_alerts_count = sum(analyzer.detect_suspicious_paths(line) for line in nginx_logs)
    print(f"Подозрительных веб-запросов: {web_alerts_count}")
    risk = analyzer.calculate_risk_score(len(bf_alerts), web_alerts_count)
    print(f"Уровень риска VPS: {risk}")
    dummy_config = "vps_secure_config.conf"
    with open(dummy_config, "w", encoding="utf-8") as f:
        f.write("PermitRootLogin no\nPasswordAuthentication no\n")
    hash_original = analyzer.get_file_hash(dummy_config)
    with open(dummy_config, "a", encoding="utf-8") as f:
        f.write("PermitRootLogin yes # Изменение для демонстрации\n")
    hash_modified = analyzer.get_file_hash(dummy_config)
    print(f"Целостность конфигурации нарушена: {hash_original != hash_modified}")
    for port in (22, 80, 443, 8080):
        print(f"Порт {port}: {'ОТКРЫТ' if analyzer.is_port_open('127.0.0.1', port) else 'ЗАКРЫТ'}")
    for path in (ssh_log_path, nginx_log_path, dummy_config):
        if os.path.exists(path):
            os.remove(path)
    print("КОНВЕЙЕР ЗАВЕРШИЛ РАБОТУ.")

if __name__ == "__main__":
    run_pipeline()
