"""
mitm_bloqueado.py - O ataque de Sauron (MITM na troca de chaves) contra a versão ATUAL.

O mitm_demo.py mostra o ataque funcionando contra o protocolo v1 (chaves sem
autenticação). Este script repete as mesmas tentativas contra o sistema de hoje
e mostra, uma a uma, qual defesa barra cada uma:

  1. Pela API         : sobrescrever as chaves ou a pré-chave de Elrond
  2. Servidor/banco   : trocar as chaves de Elrond direto no SQLite
  3. Servidor impostor: atender o cliente com outro certificado TLS
  4. LIMITE DO MODELO : Sauron com a chave da autoridade (server_authority.pem)

Como rodar (servidor e Redis no ar, a partir de vorcar.io/app):

    uv run python attacks/mitm_bloqueado.py

O script altera o app.db para simular um servidor comprometido e restaura os
dados originais ao final de cada cenário. As chaves dos personagens ficam em
attacks/_demo_mitm/ (fora do git).
"""

from __future__ import annotations

import base64
import contextlib
import io
import os
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP_DIR))
os.environ.setdefault("VORCAR_SENHA", "")   # personagens sem senha nas chaves

from Crypto.PublicKey import ECC  # noqa: E402

import cli_chat  # noqa: E402
from cli_chat import ChatClient, UntrustedKeyError, b64, der  # noqa: E402
from crypto import protocol as P  # noqa: E402

DB_PATH = APP_DIR / "app.db"
AUTHORITY_PATH = Path(os.environ.get("VORCAR_AUTORIDADE", APP_DIR / "server_authority.pem"))
WORK_DIR = APP_DIR / "attacks" / "_demo_mitm"
H = cli_chat.HTTP_URL

COLS = ("public_key", "sign_public_key", "key_certificate", "certified_at",
        "prekey_public", "prekey_id", "prekey_signature")


# ---------------------------------------------------------------- utilidades
def quiet():
  return contextlib.redirect_stdout(io.StringIO())


def title(text: str) -> None:
  print("\n" + "=" * 70 + f"\n{text}\n" + "=" * 70)


def result(label: str, ok: bool, detail: str) -> None:
  icon = "🛡️  BLOQUEADO" if ok else "⚠️  FUNCIONOU"
  print(f"   {label:<58} {icon}  ({detail})")


def db_row(user: str) -> tuple:
  con = sqlite3.connect(DB_PATH)
  row = con.execute(f"select {', '.join(COLS)} from public_keys where user_id=?", (user,)).fetchone()
  con.close()
  return row


def db_set(user: str, **values) -> None:
  con = sqlite3.connect(DB_PATH)
  sets = ", ".join(f"{k}=?" for k in values)
  con.execute(f"update public_keys set {sets} where user_id=?", (*values.values(), user))
  con.commit()
  con.close()


def db_restore(user: str, row: tuple) -> None:
  db_set(user, **dict(zip(COLS, row)))


def _pin_paths(c: ChatClient, path: Path) -> None:
  """Fixa os arquivos locais do personagem na pasta dele (caminhos absolutos)."""
  for attr in ("prekeys_file", "counters_file", "contacts_file",
               "evidence_file", "history_file"):
    setattr(c, attr, str(path / getattr(c, attr)))


def character(name: str, folder: str) -> ChatClient:
  """Cria (ou recarrega) um personagem com as chaves na própria pasta."""
  path = WORK_DIR / folder
  path.mkdir(parents=True, exist_ok=True)
  cwd = os.getcwd()
  os.chdir(path)
  try:
    with quiet():
      c = ChatClient(name)
      _pin_paths(c, path)
      c.deposit_public_key()
      c.login()
      c.publish_prekey()
  finally:
    os.chdir(cwd)
  return c


def gandalf_accepts_elrond(gandalf: ChatClient) -> tuple[bool, str]:
  """Gandalf busca as chaves de 'elrond'. True = recusou."""
  buf = io.StringIO()
  try:
    with contextlib.redirect_stdout(buf):
      gandalf.ensure_send_session("elrond", refresh=True)
    return False, "Gandalf aceitou as chaves"
  except UntrustedKeyError:
    return True, "CERTIFICADO INVÁLIDO no cliente de Gandalf"
  except ValueError as e:
    return True, "PRÉ-CHAVE INVÁLIDA" if "pré-chave" in str(e) else str(e)


def sauron_identity_as_elrond() -> tuple[ChatClient, dict]:
  """Sauron monta um 'elrond' falso: chaves dele + pré-chave assinada por ele."""
  path = WORK_DIR / "sauron_como_elrond"
  path.mkdir(parents=True, exist_ok=True)
  cwd = os.getcwd()
  os.chdir(path)
  try:
    with quiet():
      fake = ChatClient("elrond")   # NÃO se cadastra: só gera as chaves locais
      _pin_paths(fake, path)
  finally:
    os.chdir(cwd)
  spk_id = 999
  spk = ECC.generate(curve="p256")
  fake.prekeys[spk_id] = spk
  sig = P.ecdsa_sign(fake.sign_key, P.prekey_message("elrond", spk_id, der(spk)))
  values = {
      "public_key": der(fake.private_key), "sign_public_key": der(fake.sign_key),
      "prekey_public": der(spk), "prekey_id": spk_id, "prekey_signature": sig,
  }
  return fake, values


# ----------------------------------------------------------------- cenários
def cenario_api(sauron: ChatClient, fake: ChatClient, fake_values: dict) -> None:
  title("1) Pela API: Sauron tenta trocar as chaves de Elrond no servidor")
  body = {
      "public_key": b64(fake_values["public_key"]),
      "sign_public_key": b64(fake_values["sign_public_key"]),
      "registration_signature": b64(P.ecdsa_sign(fake.sign_key, P.registration_message(
          "elrond", fake_values["public_key"], fake_values["sign_public_key"]))),
  }
  anon = cli_chat.requests.Session()
  anon.trust_env = False
  anon.verify = sauron.http.verify
  r = anon.post(f"{H}/keys/elrond", json=body)
  result("POST /keys/elrond sem token", r.status_code >= 400, f"HTTP {r.status_code}")

  r = sauron.http.post(f"{H}/keys/elrond", json=body)
  result("POST /keys/elrond com o token do Sauron", r.status_code >= 400, f"HTTP {r.status_code}")

  prekey = {
      "prekey_public": b64(fake_values["prekey_public"]),
      "prekey_id": 999,
      "prekey_signature": b64(fake_values["prekey_signature"]),
  }
  r = sauron.http.post(f"{H}/keys/elrond/prekey", json=prekey)
  result("POST /keys/elrond/prekey com o token do Sauron", r.status_code >= 400,
         f"HTTP {r.status_code}")
  print("   Defesa: token de sessão do DONO + assinatura com a chave antiga (R2).")


def cenario_banco(gandalf: ChatClient, sauron: ChatClient, fake_values: dict) -> None:
  title("2) Servidor/banco comprometido: Sauron edita o app.db direto")
  original = db_row("elrond")
  try:
    db_set("elrond", **fake_values)
    ok, detail = gandalf_accepts_elrond(gandalf)
    result("Chaves do Sauron no lugar das de Elrond", ok, detail)
    db_restore("elrond", original)

    forged_auth = ECC.generate(curve="p256")
    ts = int(time.time())
    cert = P.ecdsa_sign(forged_auth, P.key_certificate_message(
        "elrond", fake_values["public_key"], fake_values["sign_public_key"], ts))
    db_set("elrond", **fake_values, key_certificate=cert, certified_at=ts)
    ok, detail = gandalf_accepts_elrond(gandalf)
    result("... + certificado assinado por OUTRA autoridade", ok, detail)
    db_restore("elrond", original)

    s = db_row("sauron")
    db_set("elrond", **dict(zip(COLS, s)))
    ok, detail = gandalf_accepts_elrond(gandalf)
    result("Chaves + certificado VÁLIDO do Sauron copiados", ok,
           detail + "; o certificado amarra o NOME")
    db_restore("elrond", original)

    db_set("elrond", prekey_public=fake_values["prekey_public"], prekey_id=999,
           prekey_signature=fake_values["prekey_signature"])
    ok, detail = gandalf_accepts_elrond(gandalf)
    result("Só a pré-chave de Elrond trocada pela do Sauron", ok, detail)
  finally:
    db_restore("elrond", original)
  print("   Defesa: certificado da autoridade sobre (nome, IK, SK) + pré-chave assinada (R7).")


# Certificado AUTOASSINADO do servidor impostor (CN=localhost), gerado só para
# esta demonstração. Não pertence à CA do mkcert, por isso deve ser recusado.
# A chave privada é descartável e pública de propósito: não use em nada real.
IMPOSTOR_CERT = """-----BEGIN CERTIFICATE-----
MIIBozCCAUigAwIBAgIUDAdr/zFzkWogE9sqOU3lu7cdLUYwCgYIKoZIzj0EAwIw
QTESMBAGA1UEAwwJbG9jYWxob3N0MSswKQYDVQQKDCJTZXJ2aWRvciBpbXBvc3Rv
ciBkbyBTYXVyb24gKGRlbW8pMB4XDTI2MDEwMTAwMDAwMFoXDTM1MTIzMDAwMDAw
MFowQTESMBAGA1UEAwwJbG9jYWxob3N0MSswKQYDVQQKDCJTZXJ2aWRvciBpbXBv
c3RvciBkbyBTYXVyb24gKGRlbW8pMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
pOdzi/zyY7W4XRjj0Xs80yVXuVO3OImNKG+K+3NSf8P736lpcieb24SkE+QSTx5L
gTPhY/CATlP4MEQjXuDVoaMeMBwwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAAB
MAoGCCqGSM49BAMCA0kAMEYCIQDJlyqeSUg5hVhkJOPG21MjIFgI7KaKyGX/Sbfp
slFEwQIhALOCihkYXNtxToMMLdM6n0GE0RTlQXrl6Am+a6HD48J1
-----END CERTIFICATE-----
"""
IMPOSTOR_KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGtErUMa7tncxxdVM
OT+5kC+ZEantfwenDsJnW3w3LDehRANCAASk53OL/PJjtbhdGOPRezzTJVe5U7c4
iY0ob4r7c1J/w/vfqWlyJ5vbhKQT5BJPHkuBM+Fj8IBOU/gwRCNe4NWh
-----END PRIVATE KEY-----
"""


def _impostor_server() -> int:
  """Sobe um servidor TLS de uma conexão com o certificado do impostor."""
  tmp = Path(tempfile.mkdtemp())
  (tmp / "cert.pem").write_text(IMPOSTOR_CERT)
  (tmp / "key.pem").write_text(IMPOSTOR_KEY)
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
  ctx.load_cert_chain(tmp / "cert.pem", tmp / "key.pem")
  sock = socket.socket()
  sock.bind(("127.0.0.1", 0))
  sock.listen(1)
  port = sock.getsockname()[1]

  def serve():
    try:
      conn, _ = sock.accept()
      with ctx.wrap_socket(conn, server_side=True) as tls:
        tls.recv(1024)
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    except (ssl.SSLError, OSError):
      pass
    finally:
      sock.close()
  threading.Thread(target=serve, daemon=True).start()
  return port


def cenario_impostor(gandalf: ChatClient) -> None:
  title("3) Servidor impostor (Forma B): proxy no meio do caminho")
  if not H.startswith("https"):
    print("   (pulado: o servidor está sem TLS; rode com HTTPS para este cenário)")
    return
  port = _impostor_server()
  try:
    gandalf.http.get(f"https://localhost:{port}/authority", timeout=5)
    result("Cliente fala com um servidor de certificado autoassinado", False,
           "conexão aceita")
  except cli_chat.requests.exceptions.SSLError:
    result("Cliente fala com um servidor de certificado autoassinado", True,
           "TLS recusado: certificado fora da CA do mkcert")
  print("   Defesa: o CLI só confia em certs/rootCA.pem; o navegador, na CA instalada.")


def cenario_limite(gandalf: ChatClient, sauron: ChatClient, fake: ChatClient,
                   fake_values: dict) -> None:
  title("4) LIMITE DO MODELO: Sauron rouba a chave da autoridade")
  if not AUTHORITY_PATH.exists():
    print(f"   (pulado: {AUTHORITY_PATH} não encontrado)")
    return
  stolen = ECC.import_key(AUTHORITY_PATH.read_text())
  original = db_row("elrond")
  try:
    ts = int(time.time())
    cert = P.ecdsa_sign(stolen, P.key_certificate_message(
        "elrond", fake_values["public_key"], fake_values["sign_public_key"], ts))
    db_set("elrond", **fake_values, key_certificate=cert, certified_at=ts)
    ok, detail = gandalf_accepts_elrond(gandalf)
    result("Chaves do Sauron certificadas com a chave ROUBADA", ok, detail)
    if not ok:
      segredo = "Elrond, o exercito parte ao amanhecer pelo portao norte."
      # o "elrond" falso consulta o servidor com o token da conta do próprio Sauron
      fake.http.headers["Authorization"] = sauron.http.headers["Authorization"]
      with quiet():
        pkt = gandalf.encrypt_for("elrond", segredo)
        lido = fake.decrypt_from("gandalf", pkt)[0]
      print(f'   Gandalf cifrou para "elrond"  : "{segredo}"')
      print(f'   Sauron decifrou               : "{lido}"')
  finally:
    db_restore("elrond", original)
    with quiet():
      with contextlib.suppress(Exception):
        gandalf.ensure_send_session("elrond", refresh=True)
  print("   Conclusão: a confiança foi transferida para a autoridade. Proteja o")
  print("   server_authority.pem (fora do servidor web, HSM) ou adote a verificação")
  print("   manual / transparência de chaves como camada extra.")


def main() -> None:
  if not DB_PATH.exists():
    sys.exit(f"app.db não encontrado em {APP_DIR}: suba o servidor a partir desta pasta.")
  print("ATAQUE DE SAURON CONTRA A VERSÃO ATUAL (servidor:", H + ")")
  try:
    gandalf = character("gandalf", "gandalf")
    character("elrond", "elrond")
    sauron = character("sauron", "sauron")
  except Exception as e:
    sys.exit(f"Não foi possível preparar os personagens: {e}\n"
             "Se as chaves locais foram apagadas, remova attacks/_demo_mitm/ e os "
             "usuários gandalf/elrond/sauron do app.db.")
  fake, fake_values = sauron_identity_as_elrond()
  with quiet():
    gandalf.ensure_send_session("elrond", refresh=True)
  print("Gandalf já conhece as chaves legítimas de Elrond (certificadas).")

  cenario_api(sauron, fake, fake_values)
  cenario_banco(gandalf, sauron, fake_values)
  cenario_impostor(gandalf)
  cenario_limite(gandalf, sauron, fake, fake_values)
  print()


if __name__ == "__main__":
  main()
