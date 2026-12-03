"""
authority.py - Autoridade do servidor que CERTIFICA as chaves dos usuários.

Cadeia de confiança (nenhum passo manual para o usuário):

  CA do mkcert  ->  certificado TLS do servidor  ->  chave da autoridade
                ->  certificado das chaves (IK + SK) de cada usuário

O cliente obtém a chave pública da autoridade em GET /authority, por HTTPS com o
certificado TLS verificado. Depois, aceita automaticamente as chaves de qualquer
contato que venham com um certificado válido dessa autoridade (inclusive após
uma troca de chaves) e recusa as que não vêm.

Contrapartida (modelo de ameaça): o servidor passa a ser CONFIÁVEL para dizer
quais são as chaves de cada usuário, como uma autoridade certificadora. Quem
alterar o banco sem a chave da autoridade é detectado; um servidor
comprometido, que tenha a chave da autoridade, consegue certificar chaves falsas.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

from Crypto.PublicKey import ECC

from crypto.protocol import ecdsa_sign, key_certificate_message

KEY_FILE = Path(os.environ.get("VORCAR_AUTORIDADE", "server_authority.pem"))

_key: ECC.EccKey | None = None


def _fp(data: bytes) -> str:
  h = hashlib.sha256(data).hexdigest()[:16]
  return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def load_or_create() -> ECC.EccKey:
  global _key
  if _key is None:
    if KEY_FILE.exists():
      _key = ECC.import_key(KEY_FILE.read_text())
      origem = f"carregada de {KEY_FILE}"
    else:
      _key = ECC.generate(curve="p256")
      KEY_FILE.write_text(_key.export_key(format="PEM"))
      origem = f"CRIADA agora e salva em {KEY_FILE}"
    print(f"🏛️  [AUTORIDADE DO SERVIDOR] chave ECDSA P-256 {origem}")
    print(f"   └─ Fingerprint: {_fp(public_der())} (os clientes a obtêm em GET /authority)")
  return _key


def public_der() -> bytes:
  return load_or_create().public_key().export_key(format="DER")


def fingerprint() -> str:
  return _fp(public_der())


def issue(user: str, ik_der: bytes, sk_der: bytes) -> tuple[bytes, int]:
  """Assina (user, IK, SK). Devolve (assinatura, emitido_em)."""
  issued_at = int(time.time())
  signature = ecdsa_sign(load_or_create(), key_certificate_message(user, ik_der, sk_der, issued_at))
  return signature, issued_at
