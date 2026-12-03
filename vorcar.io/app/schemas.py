from pydantic import BaseModel, Field


class KeyDepositPayload(BaseModel):
  """Cadastro ou troca de chaves (R2)."""
  public_key: str
  sign_public_key: str
  # assinatura da chave de assinatura NOVA sobre registration_message
  registration_signature: str
  # só na troca: assinatura da chave de assinatura ANTIGA sobre rotation_message
  rotation_signature: str | None = None


class PrekeyPayload(BaseModel):
  """R7: pré-chave ECDH assinada pela chave de assinatura do dono."""
  prekey_public: str
  prekey_id: int = Field(ge=1)
  prekey_signature: str


class PublicKeyBundle(BaseModel):
  """O que um cliente recebe ao pedir as chaves de outro usuário."""
  public_key: str
  sign_public_key: str | None = None
  prekey_public: str | None = None
  prekey_id: int | None = None
  prekey_signature: str | None = None
  key_certificate: str | None = None
  certified_at: int | None = None


class SendMessagePayload(BaseModel):
  recipient_id: str
  encrypted_content: str  # Mensagem criptografada no cliente (base64/hex)

# --- Desafio-resposta ---
class ChallengeRequest(BaseModel):
  user_id: str = Field(min_length=1, max_length=30)


class ChallengeResponse(BaseModel):
  nonce: str
  expires_in: int


class VerifyRequest(BaseModel):
  user_id: str = Field(min_length=1, max_length=30)
  nonce: str
  signature: str


class TokenResponse(BaseModel):
  access_token: str
  token_type: str = "bearer"
  expires_in: int