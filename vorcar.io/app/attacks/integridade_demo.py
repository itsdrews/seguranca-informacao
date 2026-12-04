"""
integridade_demo.py - Demonstração do pilar INTEGRIDADE.

Parte 1 (sem HMAC): mostra por que só cifrar não basta. No Blowfish-CBC,
inverter bits do IV inverte os mesmos bits do 1º bloco do texto claro:
"R$100,00" vira "R$900,00" sem que o atacante conheça a chave.

Parte 2 (com HMAC, cliente e servidor reais): cada pacote passa pelo
servidor e é alterado no caminho, como faria um servidor malicioso.
O destinatário verifica o HMAC ANTES de decifrar e descarta a alteração.

Como rodar (servidor e Redis no ar, a partir de vorcar.io/app):

    uv run python attacks/integridade_demo.py
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime

from _comum import (H, character, deliver, info, quiet, result, title,  # noqa: I001
                    try_decrypt)
from Crypto.Random import get_random_bytes

from cli_chat import b64, fp
from crypto import protocol as P
from crypto.blowfish import BlowfishCipher


# --------------------------------------------------------------- utilidades
def unpack(payload: str) -> dict:
  return json.loads(base64.b64decode(payload))


def pack(packet: dict) -> str:
  return b64(json.dumps(packet).encode("utf-8"))


def flip(b64_value: str, index: int, mask: int = 0x01) -> str:
  raw = bytearray(base64.b64decode(b64_value))
  raw[index] ^= mask
  return b64(bytes(raw))


# ------------------------------------------------------------------- parte 1
def parte_sem_hmac() -> None:
  title("PARTE 1 - Sem HMAC: o CBC é maleável")
  cipher = BlowfishCipher()
  key = get_random_bytes(16)
  original = "R$100,00 para o Sam".encode()
  iv, ct = cipher.encrypt(original, key)

  iv_alterado = bytearray(iv)
  iv_alterado[2] ^= ord("1") ^ ord("9")      # o atacante NÃO conhece a chave
  alterado = cipher.decrypt(bytes(iv_alterado), ct, key)

  info("Mensagem cifrada por frodo", f'"{original.decode()}"')
  info("Atacante inverte 4 bits do IV (byte 2)", f"{iv.hex()} -> {bytes(iv_alterado).hex()}")
  info("sam decifra, sem verificação de integridade", f'"{alterado.decode()}"')
  print("   A cifra garante sigilo, não integridade: o texto foi alterado de forma")
  print("   controlada e nada acusou. Por isso o protocolo usa HMAC antes de decifrar.")


# ------------------------------------------------------------------- parte 2
def parte_com_hmac(frodo, sam) -> None:
  title("PARTE 2 - Com HMAC-SHA256 (cifrar-depois-autenticar), pelo servidor real")
  with quiet():
    frodo._forget_sessions("sam")
    sam._forget_sessions("frodo")

  def envia(texto: str, **kw) -> str:
    with quiet():
      return deliver(frodo, sam, frodo.encrypt_for("sam", texto, **kw))

  legit = envia("Sam, encontre-me no portão às 6h.")
  bloqueado, motivo = try_decrypt(sam, "frodo", legit)
  result("Mensagem legítima", bloqueado, motivo, expect_block=False)

  pkt = unpack(envia("R$100,00 para o Sam"))
  pkt["iv"] = flip(pkt["iv"], 2, ord("1") ^ ord("9"))
  result("A mesma manobra no IV (R$100 -> R$900)", *try_decrypt(sam, "frodo", pack(pkt)))

  pkt = unpack(envia("O exército parte ao amanhecer."))
  pkt["ciphertext"] = flip(pkt["ciphertext"], 5)
  result("1 bit invertido no texto cifrado", *try_decrypt(sam, "frodo", pack(pkt)))

  a, b = unpack(envia("Mensagem A")), unpack(envia("Mensagem B"))
  a["iv"], a["ciphertext"] = b["iv"], b["ciphertext"]
  result("Cifra de outra mensagem com a tag da 1ª", *try_decrypt(sam, "frodo", pack(a)))

  pkt = unpack(envia("Mensagem com contador alterado"))
  pkt["ctr"] += 10
  result("Contador alterado (+10)", *try_decrypt(sam, "frodo", pack(pkt)))

  result("Replay: a mensagem legítima reenviada", *try_decrypt(sam, "frodo", legit))

  with quiet():
    refletido = frodo.encrypt_for("sam", "Isto é para o Sam.")
  result("Reflexão: pacote devolvido ao próprio frodo",
         *try_decrypt(frodo, "sam", refletido))
  # Mesmo que o atacante tivesse a K_mac certa, a tag não vale na direção inversa:
  r = unpack(refletido)
  sessao = frodo.send_sessions["sam"]
  vale = frodo.authenticator.verify(P.mac_input(
      "sam", "frodo", r["ctr"], sessao["ek_der"], r["spk_id"],
      base64.b64decode(r["iv"]), base64.b64decode(r["ciphertext"])),
      sessao["k_mac"], base64.b64decode(r["tag"]))
  result("... a tag conferida na direção inversa", not vale,
         "HMAC não confere com sam->frodo, mesmo com a K_mac correta")

  grupo_falso = {"id": "grp-000000000000", "members": ["frodo", "sam", "sauron"]}
  pkt = envia("Reunião secreta", group=grupo_falso)
  result("Grupo com lista de membros inconsistente", *try_decrypt(sam, "frodo", pkt))

  print("   Todos os pacotes alterados foram descartados ANTES de decifrar (ou, no")
  print("   grupo, antes de exibir). Nenhum texto adulterado chegou à tela de sam.")


def parte_assinatura(frodo, sam) -> None:
  title("EXTRA - O HMAC não prova autoria a terceiros; a assinatura ECDSA prova")
  with quiet():
    real = deliver(frodo, sam, frodo.encrypt_for("sam", "Mensagem real de frodo"))
    sam.decrypt_from("frodo", real)
  k_cifra, k_mac = [v for k, v in sam.recv_sessions.items() if k[0] == "frodo"][-1]
  pkt = unpack(real)

  # sam conhece K_cifra e K_mac da sessão: consegue um HMAC válido para um texto falso
  inner = {"text": "Frodo: entregue o anel a Sauron.",
           "timestamp": datetime.now().strftime("%H:%M:%S"),
           "msg_id": uuid.uuid4().hex, "group": None,
           "sig": b64(P.ecdsa_sign(sam.sign_key, b"assinatura feita por sam"))}
  iv, ct = sam.cipher.encrypt(json.dumps(inner).encode(), k_cifra)
  ctr = sam.counters["recv"][f"frodo|{fp(k_mac)}"] + 1
  ek = base64.b64decode(pkt["ek"])
  tag = sam.authenticator.sign(
      P.mac_input("frodo", "sam", ctr, ek, pkt["spk_id"], iv, ct), k_mac)
  forjado = pack({**pkt, "ctr": ctr, "iv": b64(iv), "ciphertext": b64(ct), "tag": b64(tag)})
  result("sam forja 'mensagem de frodo' com HMAC válido",
         *try_decrypt(sam, "frodo", forjado))
  print("   O HMAC confere (sam tem a K_mac), mas falta a assinatura de frodo:")
  print("   é isso que permite provar a um terceiro quem escreveu (não-repúdio).")


def main() -> None:
  print("DEMONSTRAÇÃO: INTEGRIDADE (servidor:", H + ")")
  parte_sem_hmac()
  frodo, sam = character("frodo"), character("sam")
  with quiet():
    for c in (frodo, sam):
      c.http.get(f"{H}/messages/pending")   # fila limpa antes de começar
  parte_com_hmac(frodo, sam)
  parte_assinatura(frodo, sam)
  print()


if __name__ == "__main__":
  main()
