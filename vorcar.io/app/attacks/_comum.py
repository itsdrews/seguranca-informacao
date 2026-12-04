"""
_comum.py - Utilidades compartilhadas pelas demonstrações dos pilares.

Os personagens (frodo, sam, pippin) usam o cliente real (cli_chat.ChatClient)
contra o servidor real; as chaves deles ficam em attacks/_demo_pilares/,
fora do git.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1]
if str(APP_DIR) not in sys.path:
  sys.path.insert(0, str(APP_DIR))
os.environ.setdefault("VORCAR_SENHA", "")   # personagens sem senha nas chaves

import cli_chat  # noqa: E402
from cli_chat import ChatClient, fp  # noqa: E402

H = cli_chat.HTTP_URL
DB_PATH = APP_DIR / "app.db"
WORK_DIR = APP_DIR / "attacks" / "_demo_pilares"
FILE_ATTRS = ("prekeys_file", "counters_file", "contacts_file",
              "evidence_file", "history_file")


def quiet():
  return contextlib.redirect_stdout(io.StringIO())


def title(text: str) -> None:
  print("\n" + "=" * 74 + f"\n{text}\n" + "=" * 74)


def result(label: str, blocked: bool, detail: str, expect_block: bool = True) -> None:
  """Uma linha de resultado. ⚠️ marca o caso em que o esperado NÃO aconteceu."""
  if blocked == expect_block:
    icon = "🛡️  BLOQUEADO" if blocked else "✅ ACEITO"
  else:
    icon = "⚠️  ACEITO (falha!)" if not blocked else "⚠️  RECUSADO (falha!)"
  print(f"   {label:<46} {icon}  ({detail})")


def info(label: str, value: str) -> None:
  print(f"   {label:<46} {value}")


def character(name: str) -> ChatClient:
  """Cria (ou recarrega) um personagem, com as chaves na pasta dele, e faz login."""
  path = WORK_DIR / name
  path.mkdir(parents=True, exist_ok=True)
  cwd = os.getcwd()
  os.chdir(path)
  try:
    with quiet():
      c = ChatClient(name)
      for attr in FILE_ATTRS:
        setattr(c, attr, str(path / getattr(c, attr)))
      c.deposit_public_key()
      c.login()
      c.publish_prekey()
  finally:
    os.chdir(cwd)
  return c


def deliver(sender: ChatClient, recipient: ChatClient, payload: str) -> str:
  """Leva o pacote pelo servidor real: POST /messages/send e GET /messages/pending."""
  r = sender.http.post(f"{H}/messages/send", json={
      "recipient_id": recipient.user_id, "encrypted_content": payload})
  r.raise_for_status()
  r = recipient.http.get(f"{H}/messages/pending")
  r.raise_for_status()
  msgs = [m for m in r.json()["messages"] if m["sender_id"] == sender.user_id]
  return msgs[-1]["encrypted_content"]


_TITLE_RE = re.compile(r"⛔ (\[[^\]]+\])")


def try_decrypt(client: ChatClient, sender_id: str, payload: str) -> tuple[bool, str]:
  """Tenta decifrar. Devolve (bloqueado, motivo ou texto) com o log ⛔ do cliente."""
  buf = io.StringIO()
  try:
    with contextlib.redirect_stdout(buf):
      text = client.decrypt_from(sender_id, payload)[0]
    return False, f'decifrado: "{text}"'
  except Exception as e:   # noqa: BLE001 - qualquer recusa conta como bloqueio
    found = _TITLE_RE.findall(buf.getvalue())
    return True, f"⛔ {found[-1]}" if found else str(e)


def session_fp(client: ChatClient, peer: str) -> str:
  """Fingerprint da K_cifra da sessão de envio client -> peer."""
  return fp(client.send_sessions[peer]["k_cifra"])


def recv_fp(client: ChatClient, sender: str) -> str:
  """Fingerprint da K_cifra mais recente derivada na recepção sender -> client."""
  keys = [v for k, v in client.recv_sessions.items() if k[0] == sender]
  return fp(keys[-1][0])
