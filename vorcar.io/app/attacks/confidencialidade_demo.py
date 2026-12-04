"""
confidencialidade_demo.py - Demonstração do pilar CONFIDENCIALIDADE.

Mostra, com o cliente e o servidor reais:

  1. O segredo é o MESMO nos dois lados e nunca trafega (fingerprints)
  2. O que um curioso com acesso total ao servidor enxerga (Redis e app.db)
  3. O segredo é NOVO a cada sessão (chave efêmera e pré-chave)
  4. Em grupo não há chave de grupo: um segredo diferente por par
  5. Sigilo futuro: mensagem antiga não é lida nem pelo dono das chaves
  6. Transporte: versão do TLS e suíte de cifras negociadas

Como rodar (servidor e Redis no ar, a partir de vorcar.io/app):

    uv run python attacks/confidencialidade_demo.py
"""

from __future__ import annotations

import base64
import json
import socket
import sqlite3
import ssl
from urllib.parse import urlparse

from _comum import (DB_PATH, H, character, deliver, info, quiet, recv_fp,  # noqa: I001
                    result, session_fp, title, try_decrypt)
from Crypto.PublicKey import ECC

import cli_chat
from crypto import protocol as P

KEY_COLS = ("public_key", "sign_public_key", "prekey_public")


def cena_par(frodo, sam) -> str:
  title("1) O segredo é o mesmo nos dois lados e nunca trafega")
  with quiet():
    frodo._forget_sessions("sam")
    pkt = frodo.encrypt_for("sam", "Sam, o anel está comigo.")
    sam.decrypt_from("frodo", pkt)
  info("K_cifra calculada por frodo (remetente)", session_fp(frodo, "sam"))
  info("K_cifra calculada por sam (destinatário)", recv_fp(sam, "frodo"))
  print("   Cada lado deriva a chave sozinho (X3DH + HKDF); no pacote só vão a chave")
  print("   efêmera PÚBLICA, o id da pré-chave, o IV, a cifra e a tag.")
  return pkt


def cena_curioso(frodo, sam) -> None:
  title("2) Um curioso com acesso TOTAL ao servidor (Redis + app.db)")
  segredo = "Encontro em Bri, na estalagem do Pônei Saltitante."
  with quiet():
    pkt = frodo.encrypt_for("sam", segredo)
  # sam está "off-line": a mensagem fica na fila do Redis
  r = frodo.http.post(f"{H}/messages/send", json={
      "recipient_id": "sam", "encrypted_content": pkt})
  r.raise_for_status()

  from redis_client import redis_client
  fila = redis_client.lrange("messages:sam", 0, -1)
  guardado = json.loads(fila[-1])
  bruto = json.loads(base64.b64decode(guardado["encrypted_content"]))
  info("Fila do Redis 'messages:sam'", f"{len(fila)} mensagem(ns)")
  info("  remetente / destinatário (metadados)", f"{guardado['sender_id']} -> sam")
  info("  ciphertext (Base64)", bruto["ciphertext"][:40] + "...")
  info("  texto claro presente na fila?",
       "SIM" if segredo.encode() in json.dumps(fila).encode() else "NÃO")

  con = sqlite3.connect(DB_PATH)
  rows = con.execute(f"select {', '.join(KEY_COLS)} from public_keys").fetchall()
  con.close()
  publicas = privadas = 0
  for row in rows:
    for raw in row:
      if raw:
        key = ECC.import_key(bytes(raw))
        privadas += key.has_private()
        publicas += not key.has_private()
  info("Chaves no app.db", f"{publicas} públicas, {privadas} privadas")
  info("Histórico de conversas no servidor", "nenhum (removido; só a fila até a entrega)")

  # o curioso tenta decifrar: tem tudo o que o servidor tem, mas nenhuma chave privada
  falso = cli_chat.ChatClient.__new__(cli_chat.ChatClient)
  falso.user_id = "sam"
  falso.prekeys = {}
  falso.recv_sessions = {}
  bloqueado, motivo = try_decrypt(falso, "frodo", pkt)
  result("Curioso tenta decifrar a mensagem da fila", bloqueado,
         "sem a IK e a pré-chave PRIVADAS de sam: " + motivo)

  with quiet():
    lida = sam.decrypt_from("frodo", deliver_pending(sam, "frodo"))[0]
  info("sam volta, busca a fila e decifra", f'"{lida}"')


def deliver_pending(client, sender_id: str) -> str:
  r = client.http.get(f"{H}/messages/pending")
  r.raise_for_status()
  return [m for m in r.json()["messages"] if m["sender_id"] == sender_id][-1][
      "encrypted_content"]


def cena_segredo_novo(frodo, sam) -> None:
  title("3) O segredo é NOVO a cada sessão (sigilo futuro)")
  linhas = []
  for rotulo, novo_login in (("Sessão A (primeira conversa)", False),
                             ("Sessão B (frodo reinicia: nova efêmera)", False),
                             ("Sessão C (sam faz login: nova pré-chave)", True)):
    with quiet():
      if novo_login:
        sam.publish_prekey()
      frodo._forget_sessions("sam")
      sam.decrypt_from("frodo", frodo.encrypt_for("sam", "teste"))
    linhas.append((rotulo, session_fp(frodo, "sam"), recv_fp(sam, "frodo")))
  for rotulo, f_lado, s_lado in linhas:
    igual = "iguais" if f_lado == s_lado else "DIFERENTES"
    info(rotulo, f"frodo {f_lado} | sam {s_lado} ({igual})")
  distintos = len({f for _, f, _ in linhas})
  info("Segredos distintos entre as 3 sessões", f"{distintos} de 3")


def cena_grupo(frodo, sam, pippin) -> None:
  title("4) Grupo: não existe chave de grupo, cada par tem o seu segredo")
  membros = sorted(["frodo", "sam", "pippin"])
  grupo = {"id": P.group_id(membros), "members": membros}
  with quiet():
    for peer in (sam, pippin):
      frodo._forget_sessions(peer.user_id)
      pkt = frodo.encrypt_for(peer.user_id, "Partimos ao amanhecer.", grupo, "msg-grupo-1")
      peer.decrypt_from("frodo", deliver(frodo, peer, pkt))
  info(f"Grupo {grupo['id']}", ", ".join(membros))
  info("frodo -> sam    (frodo | sam)",
       f"{session_fp(frodo, 'sam')} | {recv_fp(sam, 'frodo')}")
  info("frodo -> pippin (frodo | pippin)",
       f"{session_fp(frodo, 'pippin')} | {recv_fp(pippin, 'frodo')}")
  print("   A mesma mensagem foi cifrada duas vezes, uma com o segredo de cada par;")
  print("   sam não consegue ler a cópia de pippin, e vice-versa.")


def cena_sigilo_futuro(frodo, sam) -> None:
  title("5) Sigilo futuro: quem roubar as chaves de sam depois não lê o passado")
  with quiet():
    frodo._forget_sessions("sam")
    antigo = frodo.encrypt_for("sam", "Mensagem antiga, capturada na rede.")
    for _ in range(3):           # três logins de sam
      sam.publish_prekey()
  bloqueado, motivo = try_decrypt(sam, "frodo", antigo)
  result("Pacote antigo após 3 logins de sam", bloqueado,
         motivo + ": a pré-chave privada foi apagada")


def cena_tls() -> None:
  title("6) Transporte: o que trafega entre cliente e servidor")
  url = urlparse(H)
  if url.scheme != "https":
    info("Transporte", "HTTP SEM TLS: token e metadados visíveis na rede")
    return
  with quiet():
    verify, ctx = cli_chat.tls_settings()
  ctx = ctx or ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
  with socket.create_connection((url.hostname, url.port or 443), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname=url.hostname) as tls:
      info("Versão do TLS", tls.version())
      info("Suíte de cifras", tls.cipher()[0])
      info("Certificado do servidor", f"{url.hostname}: verificado pela CA do mkcert")
  print("   Na rede passam só bytes cifrados: nem o token de sessão aparece.")


def main() -> None:
  print("DEMONSTRAÇÃO: CONFIDENCIALIDADE (servidor:", H + ")")
  frodo, sam, pippin = character("frodo"), character("sam"), character("pippin")
  with quiet():
    for c in (frodo, sam, pippin):
      c.http.get(f"{H}/messages/pending")   # fila limpa antes de começar
  cena_par(frodo, sam)
  cena_curioso(frodo, sam)
  cena_segredo_novo(frodo, sam)
  cena_grupo(frodo, sam, pippin)
  cena_sigilo_futuro(frodo, sam)
  cena_tls()
  print()


if __name__ == "__main__":
  main()
