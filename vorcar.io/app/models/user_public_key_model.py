from database import Base
from sqlalchemy import Column, LargeBinary, String


class UserPublicKeyModel(Base):
  __tablename__ = "public_keys"

  user_id = Column(String, primary_key=True, index=True)
  public_key = Column(LargeBinary, nullable=False) # ECDH para acordo de chaves (sigilo)
  sign_public_key = Column(LargeBinary, nullable=True) # ECDSA para desafio-resposta (autenticação)