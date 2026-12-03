"""
cli_chat.py - Cliente de terminal do Chat E2E (protocolo v2).

Chaves de cada usuário (todas P-256):
  IK  - ECDH de identidade (fixa)            -> <usuario>_private.pem
  SK  - ECDSA de assinatura (fixa)           -> <usuario>_sign.pem
  SPK - pré-chave ECDH assinada (rotativa)   -> <usuario>_prekeys.json
  EK  - chave ECDH efêmera (só em memória, uma por conversa e execução)

Arquivos de estado (todos locais, fora do git):
  <usuario>_counters.json   contadores anti-replay (R4)
  <usuario>_contatos.json   últimas chaves certificadas vistas de cada contato
  <usuario>_evidencias.jsonl mensagens recebidas com assinatura (R6)
  <usuario>_historico.jsonl  histórico das conversas (só neste computador)

As chaves privadas podem ser protegidas por senha (R7): variável de ambiente
VORCAR_SENHA ou pergunta no terminal.

Transporte: HTTPS/WSS por padrão (certificado do mkcert, ver README).
  VORCAR_SERVIDOR  endereço do servidor (padrão https://localhost:8000;
                   use http://localhost:8000 para rodar sem TLS)
  VORCAR_CA        autoridade certificadora confiável (padrão
                   certs/rootCA.pem na raiz do repositório)
"""

import asyncio
import base64
from datetime import datetime
import getpass
import hashlib
import json
import os
from pathlib import Path
import ssl
import sys
import uuid

from Crypto.Protocol.DH import key_agreement
from Crypto.PublicKey import ECC
import requests
import websockets

from crypto.blowfish import BlowfishCipher
from crypto.hmac import MessageAuthenticator
from crypto import protocol as P

HTTP_URL = os.environ.get("VORCAR_SERVIDOR", "https://localhost:8000").rstrip("/")
WS_URL = HTTP_URL.replace("http", "ws", 1) + "/ws"
DEFAULT_CA = Path(__file__).resolve().parents[2] / "certs" / "rootCA.pem"
AUTH_CONTEXT = "vorcar-auth-v1"   # igual ao CONTEXT do auth_router.py

PREKEYS_KEPT = 3   # pré-chaves guardadas (a atual + 2 anteriores)
PEM_PROTECTION = "PBKDF2WithHMAC-SHA512AndAES256-CBC"


def fp(data: bytes) -> str:
  """Impressão digital curta (SHA-256 truncado) - permite comparar chaves
  entre os dois clientes SEM expor o valor secreto no log."""
  h = hashlib.sha256(data).hexdigest()[:16]
  return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def b64(data: bytes) -> str:
  return base64.b64encode(data).decode("ascii")


def der(key: ECC.EccKey) -> bytes:
  return key.public_key().export_key(format="DER")


def ecdh(private: ECC.EccKey, public: ECC.EccKey) -> bytes:
  return key_agreement(eph_priv=private, eph_pub=public, kdf=lambda s: s)


def import_public_p256(raw: bytes) -> ECC.EccKey:
  key = ECC.import_key(raw)
  if key.has_private() or key.curve != "NIST P-256":
    raise ValueError("chave pública P-256 inválida")
  return key


def klog(user: str, title: str, lines: list[str]):
  print(f"\r[🔐 {user}] {title}")
  for i, ln in enumerate(lines):
    print(f"   {'└─' if i == len(lines) - 1 else '├─'} {ln}")
  print("> ", end="", flush=True)


class UntrustedKeyError(ValueError):
  """As chaves de um contato não têm certificado válido da autoridade do servidor."""


def tls_settings() -> tuple[str | bool, ssl.SSLContext | None]:
  """Configuração de TLS: (verify do requests, contexto SSL do websockets).

  O cliente só confia no certificado assinado pela autoridade do mkcert.
  Assim ele AUTENTICA o servidor: um impostor sem esse certificado é recusado.
  """
  if HTTP_URL.startswith("http://"):
    print("⚠️  [SEM TLS] conexão em texto claro: token de sessão e metadados "
          "podem ser lidos na rede. Use https:// em vez de http://.")
    return True, None

  ca = Path(os.environ.get("VORCAR_CA", DEFAULT_CA))
  if not ca.exists():
    raise PermissionError(
        f"autoridade certificadora não encontrada em {ca}. Gere os certificados "
        "com o iniciar.ps1 (ou os comandos do mkcert no README) ou aponte VORCAR_CA."
    )
  context = ssl.create_default_context(cafile=str(ca))
  print(f"🔒 [TLS] {HTTP_URL} | servidor autenticado pelo certificado da CA {ca.name}")
  return str(ca), context


def get_passphrase() -> str | None:
  """R7: senha das chaves locais (vazia = arquivos sem proteção)."""
  if "VORCAR_SENHA" in os.environ:
    return os.environ["VORCAR_SENHA"] or None
  if sys.stdin.isatty():
    senha = getpass.getpass("🔑 Senha das chaves locais (Enter = sem senha): ")
    return senha or None
  return None


class ChatClient:

  def __init__(self, user_id: str, passphrase: str | None = None):
    self.user_id = user_id
    self.passphrase = passphrase

    self.cipher = BlowfishCipher()
    self.authenticator = MessageAuthenticator()

    # Chaves de identidade e de assinatura (persistentes)
    self.private_key = self._load_or_create_key(
        f"{user_id}_private.pem", "[1. CHAVE CRIADA] Par ECDH P-256 (identidade)",
        "acordo de chaves (sigilo)")
    self.public_key = self.private_key.public_key()
    self.sign_key = self._load_or_create_key(
        f"{user_id}_sign.pem", "[1b. CHAVE DE ASSINATURA] Par ECDSA P-256",
        "desafio-resposta, cadastro, pré-chave e assinatura das mensagens")

    # R7: pré-chaves assinadas { id: chave privada }
    self.prekeys_file = f"{user_id}_prekeys.json"
    self.prekeys: dict[int, ECC.EccKey] = self._load_prekeys()

    # Sessões: envio usa a efêmera própria; recebimento, a do remetente
    self.send_sessions: dict[str, dict] = {}
    self.recv_sessions: dict[tuple[str, str, int], tuple[bytes, bytes]] = {}

    self.active_recipients: set[str] = set()

    # R4: contadores por chave de sessão
    self.counters_file = f"{user_id}_counters.json"
    self.counters = self._load_json(self.counters_file, {"send": {}, "recv": {}})

    # Últimas chaves certificadas vistas de cada contato (para notar trocas)
    self.contacts_file = f"{user_id}_contatos.json"
    self.contacts: dict[str, dict] = self._load_json(self.contacts_file, {})

    # R6: evidências de autoria
    self.evidence_file = f"{user_id}_evidencias.jsonl"

    # Histórico local: o servidor não tem como devolver mensagens legíveis
    # (criptografia ponta a ponta + sigilo futuro), então cada cliente guarda o seu
    self.history_file = f"{user_id}_historico.jsonl"

    # Chave pública da autoridade do servidor (obtida por HTTPS em /authority)
    self.authority_der: bytes | None = None

    self.http = requests.Session()
    # Ignora REQUESTS_CA_BUNDLE / proxies do ambiente: senão o requests troca a
    # CA configurada abaixo pela do ambiente (comportamento conhecido do requests)
    self.http.trust_env = False
    self.http.verify, self.ssl_context = tls_settings()
    self.token: str | None = None

  # ---------------- arquivos ----------------

  @staticmethod
  def _load_json(path: str, default):
    if os.path.exists(path):
      with open(path, "rt", encoding="utf-8") as f:
        data = json.load(f)
      if isinstance(default, dict):
        return {**default, **data}
      return data
    return json.loads(json.dumps(default))

  @staticmethod
  def _save_json(path: str, data) -> None:
    tmp = path + ".tmp"
    with open(tmp, "wt", encoding="utf-8") as f:
      json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)

  def _export_pem(self, key: ECC.EccKey) -> str:
    if self.passphrase:
      return key.export_key(format="PEM", passphrase=self.passphrase,
                            protection=PEM_PROTECTION)
    return key.export_key(format="PEM")

  def _import_pem(self, pem: str, origem: str) -> ECC.EccKey:
    encrypted = "ENCRYPTED" in pem
    if encrypted and not self.passphrase:
      raise PermissionError(f"{origem} está protegido por senha (defina VORCAR_SENHA).")
    try:
      return ECC.import_key(pem, passphrase=self.passphrase if encrypted else None)
    except ValueError:
      raise PermissionError(f"senha incorreta para {origem}.")

  def _load_or_create_key(self, filename: str, title: str, uso: str) -> ECC.EccKey:
    if os.path.exists(filename):
      with open(filename, "rt") as f:
        pem = f.read()
      key = self._import_pem(pem, filename)
      if self.passphrase and "ENCRYPTED" not in pem:
        with open(filename, "wt") as f:
          f.write(self._export_pem(key))
        origem = f"CARREGADA de {filename} e regravada PROTEGIDA por senha (R7)"
      else:
        origem = f"CARREGADA de {filename}"
    else:
      key = ECC.generate(curve="p256")
      with open(filename, "wt") as f:
        f.write(self._export_pem(key))
      origem = f"CRIADA agora e salva em {filename}"
    klog(self.user_id, title, [
        f"Origem             : {origem}",
        f"Proteção do arquivo: {'senha (PBKDF2 + AES-256)' if self.passphrase else 'SEM senha'}",
        f"Uso                : {uso}",
        f"Chave pública (fp) : {fp(der(key))}",
    ])
    return key

  def _load_prekeys(self) -> dict[int, ECC.EccKey]:
    data = self._load_json(self.prekeys_file, {"items": []})
    return {
        int(item["id"]): self._import_pem(item["pem"], self.prekeys_file)
        for item in data["items"]
    }

  def _save_prekeys(self) -> None:
    items = [{"id": i, "pem": self._export_pem(k)} for i, k in sorted(self.prekeys.items())]
    self._save_json(self.prekeys_file, {"items": items})

  def _save_counters(self) -> None:
    self._save_json(self.counters_file, self.counters)

  def _save_contacts(self) -> None:
    self._save_json(self.contacts_file, self.contacts)

  # ---------------- histórico local ----------------

  def conversation_id(self) -> str | None:
    """Conversa aberta: o nome do contato ou o id do grupo."""
    recipients = sorted(self.active_recipients)
    if not recipients:
      return None
    if len(recipients) == 1:
      return recipients[0]
    return P.group_id(recipients + [self.user_id])

  def record_history(self, conversation: str, sender: str, text: str, hour: str) -> None:
    with open(self.history_file, "at", encoding="utf-8") as f:
      f.write(json.dumps({
          "conversa": conversation, "de": sender, "texto": text, "hora": hour,
          "data": datetime.now().strftime("%d/%m/%Y"),
      }, ensure_ascii=False) + "\n")

  def history(self, conversation: str, limit: int = 10) -> list[dict]:
    if not os.path.exists(self.history_file):
      return []
    with open(self.history_file, "rt", encoding="utf-8") as f:
      items = [json.loads(line) for line in f if line.strip()]
    return [i for i in items if i["conversa"] == conversation][-limit:]

  def print_history(self, conversation: str, limit: int = 10) -> None:
    items = self.history(conversation, limit)
    if not items:
      print(f"   (sem histórico local com {conversation})")
      return
    print(f"\n📜 [HISTÓRICO LOCAL] últimas {len(items)} mensagem(ns) com {conversation}:")
    for i in items:
      print(f"   [{i['data']} {i['hora']}] {i['de']}: {i['texto']}")
    print()

  # ---------------- cadastro e autenticação ----------------

  def sign_challenge(self, nonce: bytes) -> bytes:
    msg = f"{AUTH_CONTEXT}|{self.user_id}|".encode("utf-8") + nonce
    return P.ecdsa_sign(self.sign_key, msg)

  def login(self) -> None:
    resp = self.http.post(f"{HTTP_URL}/auth/challenge", json={"user_id": self.user_id})
    resp.raise_for_status()
    nonce_b64 = resp.json()["nonce"]
    nonce = base64.b64decode(nonce_b64)
    signature = self.sign_challenge(nonce)

    resp = self.http.post(f"{HTTP_URL}/auth/verify", json={
        "user_id": self.user_id, "nonce": nonce_b64, "signature": b64(signature),
    })
    if resp.status_code == 401:
      raise PermissionError(
          "o servidor recusou a assinatura: a chave local não corresponde "
          f"à cadastrada para '{self.user_id}'."
      )
    resp.raise_for_status()
    data = resp.json()
    self.token = data["access_token"]
    self.http.headers["Authorization"] = f"Bearer {self.token}"

    klog(self.user_id, "[AUTENTICADO] desafio-resposta concluído", [
        f"Nonce recebido (fp)  : {fp(nonce)} (32 bytes, válido 60 s)",
        f"Assinatura ECDSA     : {len(signature)} bytes (r||s) sobre contexto|usuário|nonce",
        f"Token de sessão      : válido por {data['expires_in']} s (valor não exibido)",
    ])

  def _deposit_body(self, ik: ECC.EccKey, sk: ECC.EccKey) -> dict:
    ik_der, sk_der = der(ik), der(sk)
    return {
        "public_key": b64(ik_der),
        "sign_public_key": b64(sk_der),
        "registration_signature": b64(
            P.ecdsa_sign(sk, P.registration_message(self.user_id, ik_der, sk_der))),
    }

  def deposit_public_key(self) -> None:
    resp = self.http.post(f"{HTTP_URL}/keys/{self.user_id}",
                          json=self._deposit_body(self.private_key, self.sign_key))
    if resp.status_code == 409:
      klog(self.user_id, "[2. CADASTRO] usuário já existe no servidor", [
          "Nada a depositar sem token; seguindo para o desafio-resposta",
      ])
      return
    resp.raise_for_status()
    klog(self.user_id, "[2. CHAVES PÚBLICAS DEPOSITADAS] no servidor", [
        f"POST /keys/{self.user_id} -> HTTP {resp.status_code} ({resp.json()['status']})",
        f"ECDH  (fp) : {fp(der(self.private_key))}",
        f"ECDSA (fp) : {fp(der(self.sign_key))}",
        "Prova de posse: assinatura de cadastro com a chave ECDSA (R2)",
    ])

  def publish_prekey(self) -> None:
    """R7: nova pré-chave a cada login; guarda só as PREKEYS_KEPT mais novas."""
    server_id = 0
    resp = self.http.get(f"{HTTP_URL}/keys/{self.user_id}")
    if resp.status_code == 200:
      server_id = resp.json().get("prekey_id") or 0
    new_id = max([server_id, *self.prekeys.keys()]) + 1

    spk = ECC.generate(curve="p256")
    spk_der = der(spk)
    signature = P.ecdsa_sign(self.sign_key, P.prekey_message(self.user_id, new_id, spk_der))
    resp = self.http.post(f"{HTTP_URL}/keys/{self.user_id}/prekey", json={
        "prekey_public": b64(spk_der), "prekey_id": new_id,
        "prekey_signature": b64(signature),
    })
    resp.raise_for_status()

    self.prekeys[new_id] = spk
    descartadas = sorted(self.prekeys)[:-PREKEYS_KEPT]
    for old in descartadas:
      del self.prekeys[old]
    self._save_prekeys()

    klog(self.user_id, f"[PRÉ-CHAVE {new_id} PUBLICADA] ECDH assinada (R7)", [
        f"Fingerprint        : {fp(spk_der)}",
        f"Assinatura ECDSA   : feita com a chave de assinatura (fp {fp(der(self.sign_key))})",
        f"Guardadas          : {', '.join(map(str, sorted(self.prekeys)))}",
        (f"Descartadas        : {', '.join(map(str, descartadas))} -> mensagens antigas "
         "cifradas com elas não podem mais ser lidas (sigilo futuro)")
        if descartadas else "Descartadas        : nenhuma",
    ])

  def rotate_keys(self) -> None:
    """R2: troca as chaves de identidade e de assinatura."""
    new_ik, new_sk = ECC.generate(curve="p256"), ECC.generate(curve="p256")
    body = self._deposit_body(new_ik, new_sk)
    body["rotation_signature"] = b64(P.ecdsa_sign(
        self.sign_key,
        P.rotation_message(self.user_id, der(new_ik), der(new_sk))))
    resp = self.http.post(f"{HTTP_URL}/keys/{self.user_id}", json=body)
    if resp.status_code != 201:
      klog(self.user_id, "⛔ [TROCA DE CHAVES RECUSADA]", [
          f"HTTP {resp.status_code}: {resp.json().get('detail')}",
      ])
      return

    old_ik_fp, old_sk_fp = fp(der(self.private_key)), fp(der(self.sign_key))
    self.private_key, self.public_key, self.sign_key = new_ik, new_ik.public_key(), new_sk
    for filename, key in ((f"{self.user_id}_private.pem", new_ik),
                          (f"{self.user_id}_sign.pem", new_sk)):
      with open(filename, "wt") as f:
        f.write(self._export_pem(key))
    self.prekeys.clear()
    self.send_sessions.clear()
    self.recv_sessions.clear()
    klog(self.user_id, "🔄 [TROCA DE CHAVES ACEITA] (R2)", [
        f"ECDH  : {old_ik_fp} -> {fp(der(new_ik))}",
        f"ECDSA : {old_sk_fp} -> {fp(der(new_sk))}",
        "Autorização: assinatura da chave ANTIGA + token do dono",
        "Novo certificado emitido pela autoridade: os contatos aceitam a troca sozinhos",
    ])
    self.publish_prekey()
    self.verify_own_certificate()

  # ---------------- Chaves dos contatos: certificadas pela autoridade ----------------
  #
  # Sem nenhum passo manual: o servidor tem uma AUTORIDADE que assina (usuário,
  # IK, SK) no cadastro e em cada troca de chaves. O cliente aceita qualquer
  # chave com certificado válido e recusa as que não têm.

  def fetch_server_keys_list(self) -> list[str]:
    try:
      resp = self.http.get(f"{HTTP_URL}/keys/")
      if resp.status_code == 200:
        return [u for u in resp.json().get("users", []) if u != self.user_id]
    except Exception as e:
      print(f"❌ Erro ao consultar servidor: {e}")
    return []

  def fetch_authority(self) -> bytes:
    """Chave da autoridade, confiável porque vem por HTTPS com o TLS verificado."""
    if self.authority_der is None:
      resp = self.http.get(f"{HTTP_URL}/authority")
      resp.raise_for_status()
      authority_der = base64.b64decode(resp.json()["public_key"])
      import_public_p256(authority_der)
      self.authority_der = authority_der
      klog(self.user_id, "[AUTORIDADE DO SERVIDOR] chave obtida", [
          f"Fingerprint : {fp(authority_der)}",
          ("Obtida por HTTPS: certificado TLS do servidor verificado (CA do mkcert)"
           if HTTP_URL.startswith("https") else
           "⚠️ Obtida SEM TLS: um intermediário poderia trocá-la"),
          "Toda chave de contato precisa de um certificado desta autoridade",
      ])
    return self.authority_der

  def _check_certificate(self, peer: str, ik_der: bytes, sk_der: bytes, data: dict) -> int:
    cert, issued_at = data.get("key_certificate"), data.get("certified_at")
    valid = bool(cert) and isinstance(issued_at, int) and P.ecdsa_verify(
        self.fetch_authority(),
        P.key_certificate_message(peer, ik_der, sk_der, issued_at),
        base64.b64decode(cert),
    )
    if not valid:
      self._forget_sessions(peer)
      klog(self.user_id, f"⛔ [CERTIFICADO INVÁLIDO] chaves de '{peer}'", [
          f"ECDH (fp) {fp(ik_der)} / ECDSA (fp) {fp(sk_der)}",
          "Sem certificado válido da autoridade do servidor: chaves RECUSADAS",
          "Causa provável: banco adulterado ou servidor impostor",
      ])
      raise UntrustedKeyError(f"as chaves de '{peer}' não têm certificado válido da autoridade.")
    return issued_at

  def fetch_bundle(self, peer: str) -> dict:
    """Busca as chaves de 'peer' e só as aceita com certificado da autoridade."""
    resp = self.http.get(f"{HTTP_URL}/keys/{peer}")
    if resp.status_code != 200:
      raise ValueError(f"chaves de '{peer}' indisponíveis (HTTP {resp.status_code}).")
    data = resp.json()
    ik_der = base64.b64decode(data["public_key"])
    sk_der = base64.b64decode(data["sign_public_key"])
    issued_at = self._check_certificate(peer, ik_der, sk_der, data)
    ik_full, sk_full = P.fingerprint_full(ik_der), P.fingerprint_full(sk_der)
    emitido = datetime.fromtimestamp(issued_at).strftime("%d/%m/%Y %H:%M:%S")

    known = self.contacts.get(peer)
    if known is None or known["ik"] != ik_full or known["sk"] != sk_full:
      if known is None:
        klog(self.user_id, f"[CONTATO NOVO] '{peer}': chaves certificadas", [
            f"ECDH  (fp) : {fp(ik_der)}",
            f"ECDSA (fp) : {fp(sk_der)}",
            f"Certificado da autoridade do servidor válido (emitido em {emitido})",
            "Nenhuma verificação manual: a autoridade garante que estas chaves são de "
            f"'{peer}'",
        ])
      else:
        self._forget_sessions(peer)
        klog(self.user_id, f"🔄 [CHAVES DO CONTATO ATUALIZADAS] '{peer}'", [
            f"ECDH : {known['ik'][:16]}… -> {ik_full[:16]}…",
            f"ECDSA: {known['sk'][:16]}… -> {sk_full[:16]}…",
            f"Troca certificada pela autoridade do servidor (emitido em {emitido}): "
            "aceita automaticamente",
        ])
      self.contacts[peer] = {
          "ik": ik_full, "sk": sk_full, "ik_der": b64(ik_der), "sk_der": b64(sk_der),
          "certificado_em": issued_at,
      }
      self._save_contacts()

    bundle = {"ik_der": ik_der, "sk_der": sk_der, "ik": import_public_p256(ik_der),
              "spk_id": data.get("prekey_id"), "spk_der": None, "spk": None}
    if data.get("prekey_public"):
      spk_der = base64.b64decode(data["prekey_public"])
      sig = base64.b64decode(data["prekey_signature"])
      if not P.ecdsa_verify(sk_der, P.prekey_message(peer, bundle["spk_id"], spk_der), sig):
        klog(self.user_id, f"⛔ [PRÉ-CHAVE INVÁLIDA] '{peer}'", [
            f"Pré-chave {bundle['spk_id']} sem assinatura válida da chave certificada de '{peer}'",
            "Possível adulteração pelo servidor: sessão NÃO criada",
        ])
        raise ValueError(f"pré-chave de '{peer}' com assinatura inválida.")
      bundle["spk_der"], bundle["spk"] = spk_der, import_public_p256(spk_der)
    return bundle

  def pinned_keys(self, peer: str) -> tuple[bytes, bytes]:
    """Últimas chaves certificadas vistas do contato (busca na primeira vez)."""
    c = self.contacts.get(peer)
    if c is None or "ik_der" not in c:
      self.fetch_bundle(peer)
      c = self.contacts[peer]
    return base64.b64decode(c["ik_der"]), base64.b64decode(c["sk_der"])

  def refresh_contact(self, peer: str) -> bool:
    """Busca de novo as chaves do contato; True se mudaram."""
    before = self.contacts.get(peer, {}).get("ik"), self.contacts.get(peer, {}).get("sk")
    self.fetch_bundle(peer)
    return before != (self.contacts[peer]["ik"], self.contacts[peer]["sk"])

  def verify_own_certificate(self) -> None:
    """Confere se o servidor certificou as MINHAS chaves atuais."""
    data = self.http.get(f"{HTTP_URL}/keys/{self.user_id}").json()
    issued_at = self._check_certificate(
        self.user_id, der(self.private_key), der(self.sign_key), data)
    klog(self.user_id, "[MEU CERTIFICADO] chaves certificadas pela autoridade do servidor", [
        f"Emitido em {datetime.fromtimestamp(issued_at).strftime('%d/%m/%Y %H:%M:%S')} "
        f"sobre ECDH {fp(der(self.private_key))} e ECDSA {fp(der(self.sign_key))}",
        "É este certificado que os contatos conferem, sem nenhum passo manual",
    ])

  def _forget_sessions(self, peer: str) -> None:
    self.send_sessions.pop(peer, None)
    for key in [k for k in self.recv_sessions if k[0] == peer]:
      del self.recv_sessions[key]

  # ---------------- R7: sessões ----------------

  def ensure_send_session(self, peer: str, refresh: bool = False) -> dict:
    session = self.send_sessions.get(peer)
    if session and not refresh:
      return session

    bundle = self.fetch_bundle(peer)
    if bundle["spk"] is None:
      raise ValueError(f"'{peer}' ainda não publicou pré-chave (precisa fazer login).")
    if session and session["spk_id"] == bundle["spk_id"]:
      return session

    ek = ECC.generate(curve="p256")   # efêmera: nunca sai da memória
    ek_der = der(ek)
    dh1 = ecdh(self.private_key, bundle["spk"])
    dh2 = ecdh(ek, bundle["ik"])
    dh3 = ecdh(ek, bundle["spk"])
    k_cifra, k_mac = P.derive_session_keys(
        dh1, dh2, dh3, self.user_id, peer, bundle["spk_id"], ek_der)
    session = {"ek_der": ek_der, "spk_id": bundle["spk_id"],
               "k_cifra": k_cifra, "k_mac": k_mac}
    self.send_sessions[peer] = session
    klog(self.user_id, f"[3. CHAVE COMPARTILHADA] sessão {self.user_id} -> {peer} (X3DH, R7)", [
        f"Pré-chave de '{peer}': id {bundle['spk_id']} (fp {fp(bundle['spk_der'])}), assinatura ✅",
        f"Chave EFÊMERA nova  : fp {fp(ek_der)} (só em memória)",
        "DH1 = ECDH(IK próprio, SPK dele) | DH2 = ECDH(EK, IK dele) | DH3 = ECDH(EK, SPK dele)",
        f"Segredo DH1‖DH2‖DH3 (fp) : {fp(dh1 + dh2 + dh3)}",
        f"HKDF (salt + info {self.user_id}->{peer}) -> K_cifra {fp(k_cifra)} / K_mac {fp(k_mac)}",
        "O segredo é NOVO a cada execução (nova efêmera) -> sigilo futuro",
        f"Evidência: '{peer}' deve exibir os MESMOS fingerprints ao decifrar",
    ])
    return session

  def recv_session(self, sender: str, ek_der: bytes, spk_id: int) -> tuple[bytes, bytes]:
    cache_key = (sender, fp(ek_der), spk_id)
    if cache_key in self.recv_sessions:
      return self.recv_sessions[cache_key]

    spk = self.prekeys.get(spk_id)
    if spk is None:
      klog(self.user_id, f"⛔ [PRÉ-CHAVE {spk_id} INDISPONÍVEL] mensagem de '{sender}'", [
          f"Pré-chaves guardadas: {', '.join(map(str, sorted(self.prekeys))) or 'nenhuma'}",
          "Descartada ou desconhecida: a mensagem não pode ser decifrada (sigilo futuro)",
      ])
      raise ValueError(f"pré-chave {spk_id} indisponível.")

    ik_der, _ = self.pinned_keys(sender)
    ek = import_public_p256(ek_der)
    dh1 = ecdh(spk, import_public_p256(ik_der))
    dh2 = ecdh(self.private_key, ek)
    dh3 = ecdh(spk, ek)
    keys = P.derive_session_keys(dh1, dh2, dh3, sender, self.user_id, spk_id, ek_der)
    self.recv_sessions[cache_key] = keys
    klog(self.user_id, f"[3. CHAVE COMPARTILHADA] sessão {sender} -> {self.user_id} (X3DH, R7)", [
        f"Efêmera de '{sender}': fp {fp(ek_der)} | minha pré-chave: id {spk_id}",
        f"Segredo DH1‖DH2‖DH3 (fp) : {fp(dh1 + dh2 + dh3)}",
        f"HKDF -> K_cifra {fp(keys[0])} / K_mac {fp(keys[1])}",
        f"Evidência: mesmos fingerprints exibidos por '{sender}' ao cifrar",
    ])
    return keys

  # ---------------- mensagens ----------------

  def encrypt_for(self, recipient_id: str, message: str,
                  group: dict | None = None, msg_id: str | None = None) -> str:
    session = self.ensure_send_session(recipient_id)
    k_cifra, k_mac = session["k_cifra"], session["k_mac"]
    msg_id = msg_id or uuid.uuid4().hex
    timestamp = datetime.now().strftime("%H:%M:%S")
    group_name = group["id"] if group else ""
    members = group["members"] if group else []

    # R6: assinatura do conteúdo, DENTRO da cifra
    signature = P.ecdsa_sign(self.sign_key, P.content_signature_message(
        self.user_id, recipient_id, msg_id, timestamp, message, group_name, members))
    inner = {"text": message, "timestamp": timestamp, "msg_id": msg_id,
             "group": group, "sig": b64(signature)}
    iv, ciphertext = self.cipher.encrypt(json.dumps(inner).encode("utf-8"), k_cifra)

    slot = f"{recipient_id}|{fp(k_mac)}"
    ctr = self.counters["send"].get(slot, 0) + 1
    self.counters["send"][slot] = ctr
    self._save_counters()

    tag = self.authenticator.sign(P.mac_input(
        self.user_id, recipient_id, ctr, session["ek_der"], session["spk_id"],
        iv, ciphertext), k_mac)
    klog(self.user_id, f"[4. CIFRANDO] para '{recipient_id}'", [
        f"K_cifra {fp(k_cifra)} / K_mac {fp(k_mac)} | contador {ctr}",
        f"IV {iv.hex()} | {len(ciphertext)} bytes cifrados | tag {tag.hex()[:16]}...",
        f"Assinatura ECDSA do conteúdo (R6): {len(signature)} bytes, vai DENTRO da cifra",
        *( [f"Grupo {group_name} (R5): membros dentro da cifra"] if group else []),
    ])
    packet = {
        "v": P.PROTOCOL_VERSION, "ctr": ctr, "ek": b64(session["ek_der"]),
        "spk_id": session["spk_id"], "iv": b64(iv),
        "ciphertext": b64(ciphertext), "tag": b64(tag),
    }
    return b64(json.dumps(packet).encode("utf-8"))

  def _reject(self, title: str, lines: list[str], error: str):
    klog(self.user_id, f"⛔ {title}", lines)
    raise ValueError(error)

  def decrypt_from(self, sender_id: str, payload_b64: str,
                   _retry: bool = True) -> tuple[str, str, dict | None]:
    packet = json.loads(base64.b64decode(payload_b64).decode("utf-8"))
    ctr, spk_id = packet.get("ctr"), packet.get("spk_id")
    if (packet.get("v") != P.PROTOCOL_VERSION or not isinstance(ctr, int) or ctr < 1
        or not isinstance(spk_id, int)):
      self._reject(f"[PACOTE RECUSADO] de '{sender_id}'", [
          f"Formato antigo ou incompleto (esperado v={P.PROTOCOL_VERSION} com ctr, ek, spk_id)",
      ], "pacote em formato antigo ou incompleto.")

    ek_der = base64.b64decode(packet["ek"])
    iv = base64.b64decode(packet["iv"])
    ciphertext = base64.b64decode(packet["ciphertext"])
    tag = base64.b64decode(packet["tag"])
    k_cifra, k_mac = self.recv_session(sender_id, ek_der, spk_id)

    # R4: direção e contador no HMAC
    if not self.authenticator.verify(P.mac_input(
        sender_id, self.user_id, ctr, ek_der, spk_id, iv, ciphertext), k_mac, tag):
      # O remetente pode ter trocado de chaves enquanto eu estava offline:
      # se o servidor tiver chaves novas CERTIFICADAS, atualiza e tenta de novo
      if _retry and self.refresh_contact(sender_id):
        return self.decrypt_from(sender_id, payload_b64, _retry=False)
      self._reject(f"[AUTENTICAÇÃO FALHOU] pacote atribuído a '{sender_id}'", [
          f"HMAC não confere com a direção {sender_id}->{self.user_id} (contador {ctr})",
          "Causa provável: adulteração, chave errada ou REFLEXÃO",
      ], "falha de autenticação HMAC (adulterada ou refletida).")

    slot = f"{sender_id}|{fp(k_mac)}"
    last = self.counters["recv"].get(slot, 0)
    if ctr <= last:
      self._reject(f"[REPLAY REJEITADO] pacote de '{sender_id}'", [
          f"Contador {ctr} <= {last} (último aceito nesta sessão)",
          "HMAC era válido: é uma cópia de mensagem já recebida",
      ], f"replay detectado (contador {ctr} já aceito).")

    inner = json.loads(self.cipher.decrypt(iv, ciphertext, k_cifra).decode("utf-8"))
    text, timestamp, msg_id = inner["text"], inner["timestamp"], inner["msg_id"]
    group = inner.get("group")

    # R5: membros autenticados (vieram dentro da cifra)
    if group is not None:
      members = group.get("members") or []
      if (self.user_id not in members or sender_id not in members
          or group.get("id") != P.group_id(members)):
        self._reject(f"[GRUPO INVÁLIDO] mensagem de '{sender_id}'", [
            f"Grupo {group.get('id')} com membros {members}",
            "Remetente ou destinatário fora da lista, ou id não corresponde aos membros",
        ], "grupo inconsistente.")

    # R6: assinatura do conteúdo com a chave de assinatura FIXADA do remetente
    _, sk_der = self.pinned_keys(sender_id)
    signature = base64.b64decode(inner.get("sig", ""))
    signed = P.content_signature_message(
        sender_id, self.user_id, msg_id, timestamp, text,
        group["id"] if group else "", group["members"] if group else [])
    if not P.ecdsa_verify(sk_der, signed, signature):
      self._reject(f"[ASSINATURA INVÁLIDA] mensagem de '{sender_id}'", [
          f"A assinatura do conteúdo não confere com a chave ECDSA de '{sender_id}' "
          f"(fp {fp(sk_der)})",
          "Mensagem descartada: autoria não comprovada (R6)",
      ], "assinatura do conteúdo inválida.")

    self.counters["recv"][slot] = ctr
    self._save_counters()
    with open(self.evidence_file, "at", encoding="utf-8") as f:
      f.write(json.dumps({
          "recebida_em": datetime.now().isoformat(timespec="seconds"),
          "remetente": sender_id, "destinatario": self.user_id, "msg_id": msg_id,
          "timestamp": timestamp, "texto": text,
          "grupo": group["id"] if group else "",
          "membros": group["members"] if group else [],
          "assinatura": b64(signature), "chave_assinatura_remetente": b64(sk_der),
      }, ensure_ascii=False) + "\n")

    klog(self.user_id, f"[5. DECIFRADO] mensagem de '{sender_id}'", [
        f"HMAC válido (K_mac {fp(k_mac)}) | direção {sender_id}->{self.user_id} | "
        f"contador {ctr} > {last}",
        f"Assinatura ECDSA de '{sender_id}' válida (fp {fp(sk_der)}) -> autoria comprovada (R6)",
        *( [f"Grupo {group['id']} autenticado: {', '.join(group['members'])} (R5)"]
           if group else []),
        f"Evidência gravada em {self.evidence_file}",
    ])
    return text, timestamp, group


async def receive_loop(ws, client: ChatClient):
  async for raw_msg in ws:
    data = json.loads(raw_msg)
    event_type = data.get("type")
    now_time = datetime.now().strftime("%H:%M:%S")

    if event_type in ("USER_CONNECTED", "USER_DISCONNECTED"):
      peer = data.get("user_id")
      if peer in client.active_recipients:
        estado = "🟢 conectou-se" if event_type == "USER_CONNECTED" else "🔴 desconectou-se"
        print(f"\r[{now_time}] [SISTEMA] {peer} {estado}.\n> ", end="", flush=True)
      continue

    if event_type == "PREKEY_UPDATED":
      # O contato publicou nova pré-chave: a próxima mensagem para ele abre
      # sessão nova (a pré-chave antiga logo será descartada por ele)
      peer = data.get("user_id")
      if client.send_sessions.pop(peer, None) is not None:
        klog(client.user_id, f"[SESSÃO RENOVADA] '{peer}' publicou a pré-chave {data.get('prekey_id')}", [
            "A próxima mensagem usa a pré-chave nova e uma nova chave efêmera",
        ])
      continue

    if event_type == "KEY_ROTATED":
      peer = data.get("user_id")
      if peer in client.contacts and peer != client.user_id:
        try:
          client.refresh_contact(peer)   # troca certificada: aceita sozinha
        except UntrustedKeyError:
          pass                           # já registrado como CERTIFICADO INVÁLIDO
        except Exception as e:
          print(f"\r⚠️ Não foi possível conferir as chaves de {peer}: {e}\n> ", end="", flush=True)
      continue

    sender = data.get("sender_id")
    encrypted_content = data.get("encrypted_content")
    if sender and encrypted_content:
      try:
        text, msg_time, group = client.decrypt_from(sender, encrypted_content)
        client.record_history(group["id"] if group else sender, sender, text, msg_time)
        prefix = f"[{group['id']}] " if group else ""
        print(f"\r[{msg_time}] {prefix}{sender} diz: {text}\n> ", end="", flush=True)
      except Exception as e:
        print(f"\r[{now_time}] ⚠️ Mensagem de {sender} descartada: {e}\n> ",
              end="", flush=True)


async def send_loop(ws, client: ChatClient):
  print_help()
  while True:
    input_text = await asyncio.to_thread(input, "> ")
    cmd = input_text.strip()
    if not cmd:
      continue
    args = cmd.split()

    try:
      if args[0] in ("/keys", "/lista"):
        users = client.fetch_server_keys_list()
        print("\n📋 [USUÁRIOS COM CHAVES NO SERVIDOR]:")
        for u in users or []:
          estado = ("✅ chaves certificadas pela autoridade" if u in client.contacts
                    else "🌐 ainda não contatado")
          print(f" ├─ {u} ({estado})")
        if not users:
          print(" └─ Nenhum outro usuário cadastrado no momento.")
        print("> ", end="", flush=True)

      elif args[0] == "/chat":
        targets = [t for t in args[1:] if t != client.user_id]
        if not targets:
          print("⚠️ Informe ao menos um destinatário. Ex: /chat bob carol")
        else:
          client.active_recipients = set(targets)
          for t in targets:
            client.ensure_send_session(t, refresh=True)
          tipo = "grupo" if len(targets) > 1 else "conversa privada"
          print(f"💬 {tipo.capitalize()} com: {', '.join(sorted(targets))}")
          client.print_history(client.conversation_id())
        print("> ", end="", flush=True)

      elif args[0] == "/historico":
        conversa = args[1] if len(args) > 1 else client.conversation_id()
        if not conversa:
          print("⚠️ Abra uma conversa com /chat ou informe: /historico <usuario|grupo>")
        else:
          client.print_history(conversa, 50)
        print("> ", end="", flush=True)

      elif args[0] == "/rotacionar":
        client.rotate_keys()

      elif args[0] == "/prekey":
        client.publish_prekey()

      elif args[0] == "/status":
        print(f"\n🎯 Destinatários ativos: {', '.join(sorted(client.active_recipients)) or 'Nenhum'}")
        print(f"🗝️  Pré-chaves guardadas: {', '.join(map(str, sorted(client.prekeys))) or 'nenhuma'}")
        print("🏛️  Contatos (chaves certificadas pela autoridade do servidor):")
        for peer, c in sorted(client.contacts.items()):
          emitido = c.get("certificado_em")
          quando = (datetime.fromtimestamp(emitido).strftime("%d/%m/%Y %H:%M")
                    if isinstance(emitido, int) else "?")
          print(f"   ├─ {peer}: ECDH {c['ik'][:16]}… (certificado em {quando})")
        print("> ", end="", flush=True)

      elif args[0] == "/ajuda":
        print_help()

      elif args[0] in ("/sair", "/exit", "/quit"):
        print("👋 Encerrando sessão...")
        sys.exit(0)

      elif cmd.startswith("/"):
        print("⚠️ Comando desconhecido. Use /ajuda.\n> ", end="", flush=True)

      else:
        await send_text(ws, client, cmd)

    except Exception as e:
      print(f"\n❌ {e}\n> ", end="", flush=True)


async def send_text(ws, client: ChatClient, text: str) -> None:
  if not client.active_recipients:
    print("⚠️ Nenhum destinatário selecionado. Use '/keys' e '/chat <usuario>'.\n> ",
          end="", flush=True)
    return

  now_time = datetime.now().strftime("%H:%M:%S")
  print(f"\033[A\r[{now_time}] {client.user_id} diz: {text}\n> ", end="", flush=True)

  recipients = sorted(client.active_recipients)
  group = None
  if len(recipients) > 1:
    members = sorted(set(recipients + [client.user_id]))
    group = {"id": P.group_id(members), "members": members}
    klog(client.user_id, f"[GRUPO {group['id']}] fan-out para {len(recipients)} membros (R5)", [
        f"Membros: {', '.join(members)} (vão DENTRO da cifra de cada cópia)",
        "Não existe chave de grupo: cada cópia usa a sessão remetente->membro",
    ])
  msg_id = uuid.uuid4().hex   # o mesmo em todas as cópias da mensagem
  client.record_history(group["id"] if group else recipients[0], client.user_id, text, now_time)

  for recipient in recipients:
    try:
      payload = {"recipient_id": recipient,
                 "encrypted_content": client.encrypt_for(recipient, text, group, msg_id)}
      if group:
        payload["group_id"] = group["id"]   # só dica de roteamento para o log
      await ws.send(json.dumps(payload))
    except Exception as e:
      print(f"\n❌ Erro ao enviar para {recipient}: {e}\n> ", end="", flush=True)


def print_help():
  print("\n" + "=" * 60)
  print("📌 COMANDOS DISPONÍVEIS:")
  print(" /keys                  - Lista usuários e o estado das chaves")
  print(" /chat <u1> [u2 ...]    - Conversa privada ou em grupo")
  print(" /rotacionar            - Troca as próprias chaves (R2)")
  print(" /prekey                - Publica uma nova pré-chave (R7)")
  print(" /historico [conversa]  - Mostra o histórico local da conversa")
  print(" /status                - Destinatários, pré-chaves e contatos certificados")
  print(" /ajuda                 - Exibe esta mensagem")
  print(" /sair                  - Encerra o chat")
  print("=" * 60 + "\n")


async def main():
  if len(sys.argv) < 2:
    print("Uso: python cli_chat.py <seu_usuario>")
    return

  user_id = sys.argv[1]
  try:
    client = ChatClient(user_id, get_passphrase())
  except PermissionError as e:
    print(f"❌ {e}")
    return

  try:
    client.http.get(f"{HTTP_URL}/", timeout=5)
  except requests.exceptions.SSLError:
    print(f"❌ [TLS] o certificado de {HTTP_URL} não é confiável (não foi emitido "
          "pela CA esperada). Conexão recusada: pode ser um servidor impostor.")
    return
  except requests.exceptions.ConnectionError:
    print(f"❌ Servidor inacessível em {HTTP_URL}. Ele está rodando "
          f"{'com TLS' if HTTP_URL.startswith('https') else 'sem TLS'}?")
    return

  print(f"🔄 Cadastrando/sincronizando chaves públicas de '{user_id}'...")
  client.deposit_public_key()

  print("🔐 Autenticando por desafio-resposta...")
  try:
    client.login()
  except PermissionError as e:
    print(f"❌ [ACESSO NEGADO] {e}")
    return
  client.publish_prekey()
  client.verify_own_certificate()
  print("✅ Autenticado.")

  try:
    async with websockets.connect(WS_URL, ssl=client.ssl_context) as ws:
      await ws.send(json.dumps({"type": "AUTH", "token": client.token}))
      await asyncio.gather(receive_loop(ws, client), send_loop(ws, client))
  except websockets.exceptions.ConnectionClosedError as e:
    if e.rcvd and e.rcvd.code in (4003, 4401):
      print(f"\n❌ [ACESSO NEGADO] {e.rcvd.reason}")
    else:
      print(f"\n🔌 Conexão encerrada pelo servidor: {e}")
  except websockets.exceptions.ConnectionClosedOK:
    print("\n👋 Conexão encerrada.")


if __name__ == "__main__":
  try:
    asyncio.run(main())
  except KeyboardInterrupt:
    print("\n👋 Chat encerrado.")
