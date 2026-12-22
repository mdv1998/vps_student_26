import re
import socket
import hashlib

def extract_ip(log_line: str) -> str | None:
    if "failed password" not in log_line.lower():
        return None
    match = re.search(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b", log_line, re.IGNORECASE)
    if not match:
        return None
    ip = match.group(1)
    try:
        socket.inet_aton(ip)
    except OSError:
        return None
    return ip

def group_by_ip(log_lines: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in log_lines:
        ip = extract_ip(line)
        if ip:
            counts[ip] = counts.get(ip, 0) + 1
    return counts

def detect_brute_force(ip_counts: dict[str, int], threshold: int = 5) -> list[str]:
    return [ip for ip, count in ip_counts.items() if count >= threshold]

def detect_suspicious_paths(log_line: str) -> bool:
    line = log_line.lower()
    signatures = ("/etc/passwd", ".env", "wp-admin", "select+union", "union+select", "shell.php",
                  "../", "%2e%2e", "union select", "select union")
    return any(signature in line for signature in signatures)

def calculate_risk_score(brute_force_alerts: int, web_alerts: int) -> str:
    score = brute_force_alerts * 3 + web_alerts
    if score == 0:
        return "LOW"
    if score < 5:
        return "MEDIUM"
    return "HIGH"

def is_port_open(ip: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except (OSError, ValueError):
        return False

def get_file_hash(filepath: str) -> str:
    digest = hashlib.sha256()
    try:
        with open(filepath, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except FileNotFoundError:
        return "FILE_NOT_FOUND"
    return digest.hexdigest()
