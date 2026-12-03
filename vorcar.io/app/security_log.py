"""
security_log.py - Blocos de log padronizados para eventos de segurança.

Usado para deixar evidência clara no terminal do servidor quando uma
tentativa é ACEITA ou RECUSADA (autenticação, token, troca de chave).
"""

from datetime import datetime


def log_event(icon: str, title: str, lines: list[str]) -> None:
    now = datetime.now().strftime("%H:%M:%S")
    print("\n" + "=" * 60)
    print(f"{icon} [{now}] [{title}]")
    for i, line in enumerate(lines):
        print(f" {'└─' if i == len(lines) - 1 else '├─'} {line}")
    print("=" * 60 + "\n")


def log_denied(title: str, lines: list[str]) -> None:
    log_event("⛔", title, lines)
