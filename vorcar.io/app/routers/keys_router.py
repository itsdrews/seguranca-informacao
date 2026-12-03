"""
keys_router.py: depósito e busca de chaves públicas.

    - Cadastro (TOFU): o primeiro a registrar um nome deposita as DUAS chaves
      públicas (ECDH para sigilo e ECDSA para autenticação);
    - Troca de chaves: só o próprio dono, autenticado por token;
    - Busca: exige token; quem pede é identificado pelo token.
"""

from __future__ import annotations

import base64
import hashlib

from Crypto.PublicKey import ECC
from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from database import get_db
from models.user_public_key_model import UserPublicKeyModel
from routers.auth_router import get_current_user, get_optional_user
from routers.websockets_router import manager
from schemas import PublicKeyPayload
from security_log import log_denied

router = APIRouter(prefix="/keys", tags=["keys"])


def _fp(data: bytes) -> str:
  h = hashlib.sha256(data).hexdigest()[:16]
  return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def _b64(data: bytes) -> str:
  return base64.b64encode(data).decode("ascii")


def _decode_p256_public_key(value: str, field: str) -> bytes:
  """Decodifica o base64 e garante que é uma chave PÚBLICA P-256 (DER/SPKI)."""
  try:
    raw = base64.b64decode(value, validate=True)
    key = ECC.import_key(raw)
  except Exception:
    raise HTTPException(status_code=400, detail=f"{field} inválida")
  if key.has_private() or key.curve != "NIST P-256":
    raise HTTPException(
        status_code=400, detail=f"{field} deve ser uma chave pública P-256"
    )
  return raw


@router.get("/", status_code=200)
def list_public_keys(
    db: Session = Depends(get_db),
    _user: str = Depends(get_current_user),
):
  """Retorna a lista de IDs de todos os usuários que possuem chave depositada."""
  records = db.query(UserPublicKeyModel).all()
  return {"users": [r.user_id for r in records]}


@router.post("/{user_id}", status_code=201)
async def deposit_public_key(
    payload: PublicKeyPayload,
    user_id: str = Path(min_length=1, max_length=30),
    db: Session = Depends(get_db),
    current_user: str | None = Depends(get_optional_user),
):
  raw = _decode_p256_public_key(payload.public_key, "public_key")
  raw_sign = (
      _decode_p256_public_key(payload.sign_public_key, "sign_public_key")
      if payload.sign_public_key
      else None
  )

  record = (
      db.query(UserPublicKeyModel)
      .filter(UserPublicKeyModel.user_id == user_id)
      .first()
  )

  if record is None:
    # PRIMEIRO CADASTRO (TOFU): aberto, mas exige as duas chaves
    if raw_sign is None:
      raise HTTPException(
          status_code=400, detail="sign_public_key é obrigatória no cadastro"
      )
    situacao = "NOVA identidade (primeiro cadastro)"
    record = UserPublicKeyModel(
        user_id=user_id, public_key=raw, sign_public_key=raw_sign
    )
    db.add(record)
  else:
    # NOME JÁ EXISTE: só o dono autenticado pode trocar as chaves
    if current_user is None:
      log_denied("TROCA DE CHAVE RECUSADA", [
          f"Usuário alvo : '{user_id}' (já cadastrado, fp ECDH {_fp(record.public_key)})",
          "Motivo       : pedido sem token de sessão",
          "Resultado    : HTTP 409, chaves mantidas",
      ])
      raise HTTPException(
          status_code=409,
          detail="Usuário já cadastrado. Autentique-se para alterar as chaves.",
      )
    if current_user != user_id:
      log_denied("TROCA DE CHAVE RECUSADA", [
          f"Usuário alvo : '{user_id}' (fp ECDH {_fp(record.public_key)})",
          f"Motivo       : autenticado como '{current_user}', não é o dono",
          "Resultado    : HTTP 403, chaves mantidas",
      ])
      raise HTTPException(
          status_code=403, detail="Você só pode alterar as suas próprias chaves."
      )
    if record.public_key == raw and (
        raw_sign is None or record.sign_public_key == raw_sign
    ):
      situacao = "mesmas chaves (re-sincronização)"
    else:
      situacao = ("⚠️ CHAVES SUBSTITUÍDAS PELO PRÓPRIO DONO! fp ECDH anterior "
                  f"{_fp(record.public_key)} -> sessões antigas ficam inválidas")
    record.public_key = raw
    if raw_sign is not None:
      record.sign_public_key = raw_sign

  try:
    db.commit()
  except IntegrityError:
    db.rollback()
    raise HTTPException(
        status_code=409, detail="Usuário cadastrado por outra requisição."
    )

  print("\n" + "=" * 60)
  print(f"📥 [DEPÓSITO DE CHAVES] Usuário: '{user_id}'")
  print(f" ├─ Situação            : {situacao}")
  print(f" ├─ Autenticado como    : {current_user or '(sem token: cadastro inicial)'}")
  print(f" ├─ ECDH  fingerprint   : {_fp(raw)}")
  if raw_sign is not None:
    print(f" ├─ ECDSA fingerprint   : {_fp(raw_sign)}")
  print(" └─ O servidor guarda APENAS chaves públicas")
  print("=" * 60 + "\n")

  await manager.broadcast_event({
      "type": "KEY_DEPOSITED",
      "user_id": user_id,
      "public_key": payload.public_key,
  })
  return {"status": "deposited", "user_id": user_id}


@router.get("/{user_id}", response_model=PublicKeyPayload)
def get_public_key(
    user_id: str,
    db: Session = Depends(get_db),
    requester: str = Depends(get_current_user),
):
  record = (
      db.query(UserPublicKeyModel)
      .filter(UserPublicKeyModel.user_id == user_id)
      .first()
  )
  if not record:
    raise HTTPException(
        status_code=404,
        detail="Nenhuma chave pública depositada para esse usuário",
    )

  print("\n" + "=" * 60)
  print(f"🔍 [DISTRIBUIÇÃO DE CHAVE] '{requester}' (via token) solicitou a chave de '{user_id}'")
  print(f" ├─ Finalidade  : '{requester}' fará ECDH local para derivar a sessão {requester}<->{user_id}")
  print(f" └─ Fingerprint : {_fp(record.public_key)}")
  print("=" * 60 + "\n")

  return PublicKeyPayload(
      public_key=_b64(record.public_key),
      sign_public_key=_b64(record.sign_public_key) if record.sign_public_key else None,
  )