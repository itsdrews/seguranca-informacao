"""
protocol.py - Formato das mensagens assinadas e autenticadas (protocolo v2).

Tudo aqui tem um espelho EXATO em frontend/src/crypto/protocol.ts: os dois
clientes (CLI e navegador) precisam produzir os mesmos bytes.

Regra de codificação: cada campo variável vai com prefixo de 2 bytes de
tamanho (field) e cada inteiro em 8 bytes big-endian (u64). Assim nenhum
campo pode "vazar" para o vizinho.

Recomendações cobertas:
  R2 - assinaturas de cadastro, de troca de chaves e de pré-chave;
  R3 - número de segurança;
  R4/R7 - dados do HMAC (direção, contador, chave efêmera, pré-chave);
  R5 - identificador do grupo;
  R6 - assinatura da mensagem em claro (não-repúdio);
  R7 - derivação X3DH (3 ECDH + HKDF com salt e info).
"""

from __future__ import annotations

import hashlib

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS

PROTOCOL_VERSION = 2

REGISTER_LABEL = b"vorcar-register-v1"
ROTATE_LABEL = b"vorcar-rotate-v1"
PREKEY_LABEL = b"vorcar-prekey-v1"
MAC_LABEL = b"vorcar-mac-v2"
SIG_LABEL = b"vorcar-msg-sig-v2"
KDF_LABEL = b"vorcar-e2e-v2"
SAFETY_LABEL = b"vorcar-safety-v1"

# salt fixo e público do HKDF (R7): separa este protocolo de qualquer outro uso
KDF_SALT = hashlib.sha256(KDF_LABEL).digest()


def field(data: bytes) -> bytes:
  if len(data) > 0xFFFF:
    raise ValueError("campo grande demais")
  return len(data).to_bytes(2, "big") + data


def u64(value: int) -> bytes:
  return value.to_bytes(8, "big")


def text(value: str) -> bytes:
  return field(value.encode("utf-8"))


def fingerprint_full(der: bytes) -> str:
  """SHA-256 completo da chave pública (usado na fixação TOFU)."""
  return hashlib.sha256(der).hexdigest()


# ---------------- ECDSA (r||s, 64 bytes: mesmo formato da Web Crypto) ----------------

def ecdsa_sign(key: ECC.EccKey, message: bytes) -> bytes:
  return DSS.new(key, "fips-186-3").sign(SHA256.new(message))


def ecdsa_verify(public_der: bytes, message: bytes, signature: bytes) -> bool:
  try:
    key = ECC.import_key(public_der)
    DSS.new(key, "fips-186-3").verify(SHA256.new(message), signature)
    return True
  except (ValueError, TypeError):
    return False


# ---------------- R2: cadastro, troca de chaves, pré-chave ----------------

def registration_message(user: str, ik_der: bytes, sk_der: bytes) -> bytes:
  """Assinada pela chave de assinatura NOVA: prova posse e amarra IK a SK."""
  return field(REGISTER_LABEL) + text(user) + field(ik_der) + field(sk_der)


def rotation_message(user: str, new_ik_der: bytes, new_sk_der: bytes) -> bytes:
  """Assinada pela chave de assinatura ANTIGA: autoriza a troca."""
  return field(ROTATE_LABEL) + text(user) + field(new_ik_der) + field(new_sk_der)


def prekey_message(user: str, prekey_id: int, spk_der: bytes) -> bytes:
  """Assinada pela chave de assinatura do dono da pré-chave."""
  return field(PREKEY_LABEL) + text(user) + u64(prekey_id) + field(spk_der)


# ---------------- R7: derivação da chave de sessão (X3DH simplificado) ----------------

def session_info(sender: str, recipient: str, spk_id: int, ek_der: bytes) -> bytes:
  return field(KDF_LABEL) + text(sender) + text(recipient) + u64(spk_id) + field(ek_der)


def derive_session_keys(
    dh1: bytes, dh2: bytes, dh3: bytes,
    sender: str, recipient: str, spk_id: int, ek_der: bytes,
) -> tuple[bytes, bytes]:
  """K_cifra (16 bytes, Blowfish) e K_mac (16 bytes, HMAC).

  dh1 = ECDH(IK_remetente, SPK_destinatário)  -> autentica o remetente
  dh2 = ECDH(EK_remetente, IK_destinatário)   -> autentica o destinatário
  dh3 = ECDH(EK_remetente, SPK_destinatário)  -> sigilo futuro: some quando
        a efêmera e a pré-chave são descartadas
  """
  k_cifra, k_mac = HKDF(
      master=dh1 + dh2 + dh3,
      key_len=16,
      salt=KDF_SALT,
      hashmod=SHA256,
      num_keys=2,
      context=session_info(sender, recipient, spk_id, ek_der),
  )
  return k_cifra, k_mac


# ---------------- R4: dados autenticados pelo HMAC ----------------

def mac_input(sender: str, recipient: str, ctr: int, ek_der: bytes,
              spk_id: int, iv: bytes, ciphertext: bytes) -> bytes:
  return (
      field(MAC_LABEL) + text(sender) + text(recipient) + u64(ctr)
      + field(ek_der) + u64(spk_id) + field(iv) + field(ciphertext)
  )


# ---------------- R5: grupo ----------------

def group_id(members: list[str]) -> str:
  joined = "\n".join(sorted(set(members))).encode("utf-8")
  return "grp-" + hashlib.sha256(joined).hexdigest()[:12]


# ---------------- R6: assinatura do conteúdo (não-repúdio) ----------------

def content_signature_message(
    sender: str, recipient: str, msg_id: str, timestamp: str, body: str,
    group: str = "", members: list[str] | None = None,
) -> bytes:
  return (
      field(SIG_LABEL) + text(sender) + text(recipient) + text(msg_id)
      + text(timestamp) + text(body) + text(group)
      + text("\n".join(sorted(members or [])))
  )


# ---------------- R3: número de segurança ----------------

def safety_number(user_a: str, ik_a: bytes, sk_a: bytes,
                  user_b: str, ik_b: bytes, sk_b: bytes) -> str:
  """60 dígitos em 12 grupos de 5, iguais nos dois lados da conversa."""
  parts = sorted([(user_a, ik_a, sk_a), (user_b, ik_b, sk_b)], key=lambda p: p[0])
  data = field(SAFETY_LABEL)
  for name, ik, sk in parts:
    data += text(name) + field(ik) + field(sk)
  number = int.from_bytes(hashlib.sha256(data).digest(), "big") % (10 ** 60)
  digits = f"{number:060d}"
  return " ".join(digits[i:i + 5] for i in range(0, 60, 5))
