"""Детерминированные примеры строк журналов для локального запуска Mini-SOC."""


def generate_mock_ssh_logs(num_lines: int) -> list[str]:
    examples = (
        "Failed password for invalid user demo from 192.0.2.10 port 22400 ssh2",
        "Invalid user demo from 192.0.2.10 port 22401",
        "Failed password for demo from 198.51.100.25 port 22402 ssh2",
        "Accepted password for demo from 203.0.113.5 port 22403 ssh2",
    )
    return [
        f"Sep 02 12:00:{index % 60:02} demo sshd[1000]: {examples[index % len(examples)]}"
        for index in range(num_lines)
    ]


def generate_mock_nginx_logs(num_lines: int) -> list[str]:
    examples = (("/", 200), ("/img/logo.png", 200), ("/.env", 404))
    lines: list[str] = []
    for index in range(num_lines):
        path, status = examples[index % len(examples)]
        lines.append(f'192.0.2.10 - - [02/Sep/2026:12:00:00 +0000] "GET {path} HTTP/1.1" {status} 150')
    return lines
