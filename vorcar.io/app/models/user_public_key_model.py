from database import Base
from sqlalchemy import Column, DateTime, Integer, LargeBinary, String, func


class UserPublicKeyModel(Base):
  __tablename__ = "public_keys"

  user_id = Column(String, primary_key=True, index=True)
  public_key = Column(LargeBinary, nullable=False) # ECDH de identidade (IK)
  sign_public_key = Column(LargeBinary, nullable=True) # ECDSA (desafio-resposta e assinaturas)

  # R7: pré-chave assinada (SPK), trocada periodicamente pelo dono
  prekey_public = Column(LargeBinary, nullable=True)
  prekey_id = Column(Integer, nullable=True)
  prekey_signature = Column(LargeBinary, nullable=True)

  # Certificado emitido pela autoridade do servidor sobre (user, IK, SK)
  key_certificate = Column(LargeBinary, nullable=True)
  certified_at = Column(Integer, nullable=True)


class KeyHistoryModel(Base):
  """R2: trilha de auditoria de cadastros e trocas de chaves."""
  __tablename__ = "key_history"

  id = Column(Integer, primary_key=True, autoincrement=True)
  user_id = Column(String, index=True, nullable=False)
  event = Column(String, nullable=False)  # "cadastro" | "troca"
  old_ik_fp = Column(String, nullable=True)
  old_sk_fp = Column(String, nullable=True)
  new_ik_fp = Column(String, nullable=False)
  new_sk_fp = Column(String, nullable=False)
  created_at = Column(DateTime, server_default=func.now(), nullable=False)
