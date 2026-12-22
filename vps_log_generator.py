"""Генератор тестовых SSH и Nginx логов для локальной демонстрации."""
import random

def generate_mock_ssh_logs(num_lines: int = 100) -> list[str]:
    ips = ["192.168.1.55", "203.0.113.10", "198.51.100.22", "10.0.0.8"]
    lines = []
    for i in range(num_lines):
        ip = ips[i % len(ips)]
        if i % 4 != 0:
            lines.append(f"Dec 22 03:{i % 60:02d}:00 server sshd[1000]: Failed password for invalid user admin from {ip} port 43210 ssh2")
        else:
            lines.append(f"Dec 22 03:{i % 60:02d}:00 server sshd[1000]: Accepted password for admin from {ip} port 43210 ssh2")
    return lines

def generate_mock_nginx_logs(num_lines: int = 50) -> list[str]:
    paths = ["/index.html", "/etc/passwd", "/.env", "/products", "/wp-admin"]
    lines = []
    for i in range(num_lines):
        ip = f"198.51.100.{(i % 20) + 1}"
        path = paths[i % len(paths)]
        lines.append(f'{ip} - - [22/Dec/2026:03:{i % 60:02d}:00 +0000] "GET {path} HTTP/1.1" 404 150')
    return lines
