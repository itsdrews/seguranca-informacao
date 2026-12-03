"""
keys_router.py: depósito, troca e busca de chaves públicas.

    - Cadastro (TOFU): o primeiro a registrar um nome deposita as DUAS chaves
      públicas (ECDH de identidade + ECDSA) e prova posse da ECDSA assinando
      registration_message (R2);
    - Troca de chaves: só o próprio dono, autenticado por token E com a
      assinatura da chave de assinatura ANTIGA sobre rotation_message (R2).
      Cada cadastro/troca fica em key_history e a troca gera KEY_ROTATED;
    - Pré-chave (R7): ECDH de médio prazo, assinada pelo dono, publicada a
      cada login. Dá sigilo futuro às mensagens;
    - Busca: exige token; quem pede é identificado pelo token.
"""

from __future__ import annotations

import base64
import binascii
import hashlib

from Crypto.PublicKey import ECC
from fastapi import APIRouter, Depends, HTTPException, Path
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import authority
from crypto.protocol import (
    ecdsa_verify,
    prekey_message,
    registration_message,
    rotation_message,
)
from database import get_db
from models.user_public_key_model import KeyHistoryModel, UserPublicKeyModel
from routers.auth_router import get_current_user, get_optional_user
from routers.websockets_router import manager
from schemas import KeyDepositPayload, PrekeyPayload, PublicKeyBundle
from security_log import log_denied, log_event

router = APIRouter(prefix="/keys", tags=["keys"])


def _fp(data: bytes) -> str:
  h = hashlib.sha256(data).hexdigest()[:16]
  return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def _b64(data: bytes) -> str:
  return base64.b64encode(data).decode("ascii")


def _decode_b64(value: str, field: str) -> bytes:
  try:
    return base64.b64decode(value, validate=True)
  except (binascii.Error, ValueError):
    raise HTTPException(status_code=400, detail=f"{field} com base64 inválido")


def _decode_p256_public_key(value: str, field: str) -> bytes:
  """Decodifica o base64 e garante que é uma chave PÚBLICA P-256 (DER/SPKI)."""
  raw = _decode_b64(value, field)
  try:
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
    payload: KeyDepositPayload,
    user_id: str = Path(min_length=1, max_length=30),
    db: Session = Depends(get_db),
    current_user: str | None = Depends(get_optional_user),
):
  raw = _decode_p256_public_key(payload.public_key, "public_key")
  raw_sign = _decode_p256_public_key(payload.sign_public_key, "sign_public_key")
  reg_sig = _decode_b64(payload.registration_signature, "registration_signature")

  # Prova de posse da chave de assinatura NOVA, amarrando-a à chave ECDH
  if not ecdsa_verify(raw_sign, registration_message(user_id, raw, raw_sign), reg_sig):
    log_denied("CADASTRO DE CHAVES RECUSADO", [
        f"Usuário   : '{user_id}'",
        "Motivo    : assinatura de cadastro não confere com a chave ECDSA enviada",
        "Resultado : HTTP 400",
    ])
    raise HTTPException(status_code=400, detail="registration_signature inválida")

  record = (
      db.query(UserPublicKeyModel)
      .filter(UserPublicKeyModel.user_id == user_id)
      .first()
  )

  if record is None:
    # PRIMEIRO CADASTRO (TOFU): aberto, com prova de posse
    record = UserPublicKeyModel(
        user_id=user_id, public_key=raw, sign_public_key=raw_sign
    )
    db.add(record)
    db.add(KeyHistoryModel(
        user_id=user_id, event="cadastro",
        new_ik_fp=_fp(raw), new_sk_fp=_fp(raw_sign),
    ))
    event_type = "KEY_DEPOSITED"
    titulo = "CADASTRO DE CHAVES"
    linhas = ["Situação         : NOVA identidade (primeiro cadastro)"]

  elif record.public_key == raw and record.sign_public_key == raw_sign:
    # Mesmas chaves: re-sincronização, nada a gravar
    log_event("📥", "CHAVES RE-SINCRONIZADAS", [
        f"Usuário : '{user_id}' (chaves idênticas às cadastradas)",
    ])
    return {"status": "unchanged", "user_id": user_id}

  else:
    # TROCA: dono autenticado E autorização assinada pela chave ANTIGA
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
    rot_sig = (
        _decode_b64(payload.rotation_signature, "rotation_signature")
        if payload.rotation_signature else None
    )
    if rot_sig is None or not ecdsa_verify(
        record.sign_public_key, rotation_message(user_id, raw, raw_sign), rot_sig
    ):
      log_denied("TROCA DE CHAVE RECUSADA", [
          f"Usuário alvo : '{user_id}' (autenticado como o dono)",
          f"Motivo       : sem assinatura válida da chave ANTIGA (fp ECDSA {_fp(record.sign_public_key)})",
          "Resultado    : HTTP 403, chaves mantidas",
      ])
      raise HTTPException(
          status_code=403,
          detail="A troca precisa ser assinada pela chave de assinatura atual.",
      )

    old_ik, old_sk = record.public_key, record.sign_public_key
    record.public_key = raw
    record.sign_public_key = raw_sign
    # A pré-chave antiga foi assinada pela chave antiga: deixa de valer
    record.prekey_public = None
    record.prekey_id = None
    record.prekey_signature = None
    db.add(KeyHistoryModel(
        user_id=user_id, event="troca",
        old_ik_fp=_fp(old_ik), old_sk_fp=_fp(old_sk),
        new_ik_fp=_fp(raw), new_sk_fp=_fp(raw_sign),
    ))
    event_type = "KEY_ROTATED"
    titulo = "TROCA DE CHAVES ACEITA"
    linhas = [
        f"Situação         : 🔄 {_fp(old_ik)} -> {_fp(raw)} (ECDH)",
        f"                   {_fp(old_sk)} -> {_fp(raw_sign)} (ECDSA)",
        "Autorização      : token do dono + assinatura da chave ANTIGA ✅",
        "Pré-chave antiga : descartada (o dono publica outra)",
    ]

  # Autoridade do servidor certifica (usuário, IK, SK): é o que os outros
  # clientes conferem, sem nenhuma verificação manual
  record.key_certificate, record.certified_at = authority.issue(user_id, raw, raw_sign)

  try:
    db.commit()
  except IntegrityError:
    db.rollback()
    raise HTTPException(
        status_code=409, detail="Usuário cadastrado por outra requisição."
    )

  log_event("📥", titulo, [
      f"Usuário          : '{user_id}'",
      *linhas,
      f"ECDH  fingerprint: {_fp(raw)}",
      f"ECDSA fingerprint: {_fp(raw_sign)}",
      "Prova de posse   : assinatura de cadastro válida ✅",
      f"Certificado      : emitido pela autoridade do servidor (fp {authority.fingerprint()})",
      "O servidor guarda APENAS chaves públicas; evento registrado em key_history",
  ])

  await manager.broadcast_event({
      "type": event_type,
      "user_id": user_id,
      "public_key": payload.public_key,
      "sign_public_key": payload.sign_public_key,
  })
  return {"status": "deposited" if event_type == "KEY_DEPOSITED" else "rotated",
          "user_id": user_id}


@router.post("/{user_id}/prekey", status_code=201)
async def publish_prekey(
    payload: PrekeyPayload,
    user_id: str = Path(min_length=1, max_length=30),
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user),
):
  if current_user != user_id:
    log_denied("PRÉ-CHAVE RECUSADA", [
        f"Usuário alvo : '{user_id}'",
        f"Motivo       : autenticado como '{current_user}', não é o dono",
        "Resultado    : HTTP 403",
    ])
    raise HTTPException(status_code=403, detail="Só o dono publica a própria pré-chave.")

  record = (
      db.query(UserPublicKeyModel)
      .filter(UserPublicKeyModel.user_id == user_id)
      .first()
  )
  if record is None or record.sign_public_key is None:
    raise HTTPException(status_code=404, detail="Usuário sem chaves cadastradas.")

  spk = _decode_p256_public_key(payload.prekey_public, "prekey_public")
  sig = _decode_b64(payload.prekey_signature, "prekey_signature")

  if not ecdsa_verify(
      record.sign_public_key, prekey_message(user_id, payload.prekey_id, spk), sig
  ):
    log_denied("PRÉ-CHAVE RECUSADA", [
        f"Usuário   : '{user_id}' (pré-chave {payload.prekey_id})",
        "Motivo    : assinatura não confere com a chave ECDSA cadastrada",
        "Resultado : HTTP 400",
    ])
    raise HTTPException(status_code=400, detail="prekey_signature inválida")

  if record.prekey_id is not None and payload.prekey_id <= record.prekey_id:
    log_denied("PRÉ-CHAVE RECUSADA", [
        f"Usuário   : '{user_id}'",
        f"Motivo    : id {payload.prekey_id} não é maior que o atual ({record.prekey_id})",
        "Resultado : HTTP 409 (impede reapresentar uma pré-chave antiga)",
    ])
    raise HTTPException(status_code=409, detail="prekey_id precisa ser maior que o atual.")

  anterior = record.prekey_id
  record.prekey_public = spk
  record.prekey_id = payload.prekey_id
  record.prekey_signature = sig
  db.commit()

  log_event("🗝️", "PRÉ-CHAVE PUBLICADA", [
      f"Usuário     : '{user_id}'",
      f"Pré-chave   : id {payload.prekey_id} (anterior: {anterior or 'nenhuma'})",
      f"Fingerprint : {_fp(spk)}",
      "Assinatura  : ECDSA do dono verificada ✅",
      "Sigilo futuro: mensagens novas usam esta pré-chave + chave efêmera",
      "Clientes avisados (PREKEY_UPDATED) para renovar as sessões com este usuário",
  ])

  # Quem já tem sessão aberta com este usuário precisa passar a usar a nova
  # pré-chave: as antigas são descartadas pelo dono depois de algumas trocas.
  await manager.broadcast_event(
      {"type": "PREKEY_UPDATED", "user_id": user_id, "prekey_id": payload.prekey_id},
      exclude_user=user_id,
  )
  return {"status": "published", "prekey_id": payload.prekey_id}


@router.get("/{user_id}", response_model=PublicKeyBundle)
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

  log_event("🔍", "DISTRIBUIÇÃO DE CHAVES", [
      f"Pedido               : '{requester}' (via token) pediu as chaves de '{user_id}'",
      f"Identidade ECDH (fp) : {_fp(record.public_key)}",
      f"Assinatura ECDSA (fp): {_fp(record.sign_public_key) if record.sign_public_key else '-'}",
      f"Pré-chave            : {('id ' + str(record.prekey_id) + ', fp ' + _fp(record.prekey_public)) if record.prekey_public else 'não publicada'}",
      f"Certificado          : {'emitido pela autoridade do servidor' if record.key_certificate else 'AUSENTE'}",
      f"Finalidade           : '{requester}' faz o acordo X3DH localmente; o servidor não vê o segredo",
  ])

  return PublicKeyBundle(
      public_key=_b64(record.public_key),
      sign_public_key=_b64(record.sign_public_key) if record.sign_public_key else None,
      prekey_public=_b64(record.prekey_public) if record.prekey_public else None,
      prekey_id=record.prekey_id,
      prekey_signature=_b64(record.prekey_signature) if record.prekey_signature else None,
      key_certificate=_b64(record.key_certificate) if record.key_certificate else None,
      certified_at=record.certified_at,
  )
