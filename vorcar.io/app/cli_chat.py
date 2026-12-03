import asyncio
import base64
from datetime import datetime
import json
import os
import sys
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
import requests
import websockets

from crypto.blowfish import BlowfishCipher
from crypto.hmac import MessageAuthenticator
from crypto.kdf import KeyDerivator

import hashlib

HTTP_URL = "http://localhost:8000"
AUTH_CONTEXT = "vorcar-auth-v1"   # igual ao CONTEXT do auth_router.py

# R4: versão do formato do pacote e rótulo do HMAC (igual em messageCrypto.ts)
PACKET_VERSION = 1
MAC_LABEL = b"chat-e2e-mac-v1"


def _field(data: bytes) -> bytes:
  """Campo com prefixo de 2 bytes de tamanho: evita ambiguidade entre campos."""
  return len(data).to_bytes(2, "big") + data


def mac_input(sender: str, recipient: str, ctr: int, iv: bytes,
              ciphertext: bytes) -> bytes:
  """Dados autenticados pelo HMAC (R4).

  Inclui DIREÇÃO (remetente -> destinatário) e CONTADOR, além de IV e cifra:
    - pacote refletido (alice->bob devolvido como bob->alice) não confere;
    - pacote repetido traz um contador já aceito e é rejeitado.
  """
  return (
      _field(MAC_LABEL)
      + _field(sender.encode("utf-8"))
      + _field(recipient.encode("utf-8"))
      + ctr.to_bytes(8, "big")
      + iv
      + ciphertext
  )


def fp(data: bytes) -> str:
  """Impressão digital curta (SHA-256 truncado) - permite comparar chaves
  entre os dois clientes SEM expor o valor secreto no log."""
  h = hashlib.sha256(data).hexdigest()[:16]
  return ":".join(h[i:i + 4] for i in range(0, 16, 4))


def klog(user: str, title: str, lines: list[str]):
  print(f"\r[🔐 {user}] {title}")
  for i, ln in enumerate(lines):
    print(f"   {'└─' if i == len(lines) - 1 else '├─'} {ln}")
  print("> ", end="", flush=True)
WS_URL = "ws://localhost:8000/ws"


class ChatClient:

  def __init__(self, user_id: str):
    self.user_id = user_id

    # Chave Privada Persistente
    self.private_key = self._load_or_create_identity_key()
    self.public_key = self.private_key.public_key()

    self.derivator = KeyDerivator(key_len=16)
    self.cipher = BlowfishCipher()
    self.authenticator = MessageAuthenticator()

    # Dicionário de sessões ativas: { recipient_id: (cipher_key, mac_key) }
    self.sessions: dict[str, tuple[bytes, bytes]] = {}
    # Conjunto de destinatários ativos da conversa atual
    self.active_recipients: set[str] = set()

    # R4: contadores por sentido, persistidos em disco
    # send["dest|fp(K_mac)"] = último ENVIADO; recv["rem|fp(K_mac)"] = último ACEITO
    # Indexar pela chave de sessão faz os contadores recomeçarem sozinhos
    # quando uma das identidades muda (pacotes antigos já falham no HMAC).
    self.counters_file = f"{self.user_id}_counters.json"
    self.counters = self._load_counters()

    # Chave de ASSINATURA (ECDSA): usada só no desafio-resposta
    self.sign_key = self._load_or_create_sign_key()
    # Sessão HTTP que carregará o "Authorization: Bearer <token>"
    self.http = requests.Session()
    self.token: str | None = None

  def _load_counters(self) -> dict[str, dict[str, int]]:
    if os.path.exists(self.counters_file):
      with open(self.counters_file, "rt") as f:
        data = json.load(f)
      return {"send": data.get("send", {}), "recv": data.get("recv", {})}
    return {"send": {}, "recv": {}}

  def _save_counters(self) -> None:
    tmp = self.counters_file + ".tmp"
    with open(tmp, "wt") as f:
      json.dump(self.counters, f)
    os.replace(tmp, self.counters_file)

  def _load_or_create_identity_key(self) -> ECC.EccKey:
    key_filename = f"{self.user_id}_private.pem"
    if os.path.exists(key_filename):
      with open(key_filename, "rt") as f:
        key = ECC.import_key(f.read())
      origem = f"CARREGADA de {key_filename} (identidade já existente)"
    else:
      key = ECC.generate(curve="p256")
      with open(key_filename, "wt") as f:
        f.write(key.export_key(format="PEM"))
      origem = f"CRIADA agora e salva em {key_filename}"
    pub_der = key.public_key().export_key(format="DER")
    klog(self.user_id, "[1. CHAVE CRIADA] Par de chaves ECDH P-256 (identidade)", [
        f"Origem              : {origem}",
        f"Chave privada       : permanece SOMENTE neste cliente (nunca enviada)",
        f"Chave pública (fp)  : {fp(pub_der)}",
    ])
    return key

  def _load_or_create_sign_key(self) -> ECC.EccKey:
    key_filename = f"{self.user_id}_sign.pem"
    if os.path.exists(key_filename):
      with open(key_filename, "rt") as f:
        key = ECC.import_key(f.read())
      origem = f"CARREGADA de {key_filename}"
    else:
      key = ECC.generate(curve="p256")
      with open(key_filename, "wt") as f:
        f.write(key.export_key(format="PEM"))
      origem = f"CRIADA agora e salva em {key_filename}"
    klog(self.user_id, "[1b. CHAVE DE ASSINATURA] Par ECDSA P-256 (autenticação)", [
        f"Origem              : {origem}",
        "Uso                 : SOMENTE assinar desafios (não cifra, não deriva)",
        f"Chave pública (fp)  : {fp(key.public_key().export_key(format='DER'))}",
    ])
    return key

  def sign_challenge(self, nonce: bytes) -> bytes:
    msg = f"{AUTH_CONTEXT}|{self.user_id}|".encode("utf-8") + nonce
    # "fips-186-3" com encoding padrão = r||s (64 bytes), mesmo formato da Web Crypto
    return DSS.new(self.sign_key, "fips-186-3").sign(SHA256.new(msg))

  def login(self) -> None:
    resp = self.http.post(
        f"{HTTP_URL}/auth/challenge", json={"user_id": self.user_id}
    )
    resp.raise_for_status()
    nonce_b64 = resp.json()["nonce"]
    nonce = base64.b64decode(nonce_b64)

    signature = self.sign_challenge(nonce)

    resp = self.http.post(f"{HTTP_URL}/auth/verify", json={
        "user_id": self.user_id,
        "nonce": nonce_b64,
        "signature": base64.b64encode(signature).decode("ascii"),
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

  def deposit_public_key(self) -> None:
    ecdh_der = self.public_key.export_key(format="DER")
    sign_der = self.sign_key.public_key().export_key(format="DER")
    resp = self.http.post(f"{HTTP_URL}/keys/{self.user_id}", json={
        "public_key": base64.b64encode(ecdh_der).decode("ascii"),
        "sign_public_key": base64.b64encode(sign_der).decode("ascii"),
    })
    if resp.status_code == 409:
      klog(self.user_id, "[2. CADASTRO] usuário já existe no servidor", [
          "Nada a depositar sem token; seguindo para o desafio-resposta",
      ])
      return
    resp.raise_for_status()
    klog(self.user_id, "[2. CHAVES PÚBLICAS DEPOSITADAS] no servidor", [
        f"POST /keys/{self.user_id} -> HTTP {resp.status_code}",
        f"ECDH  (fp) : {fp(ecdh_der)}",
        f"ECDSA (fp) : {fp(sign_der)}",
    ])

  def fetch_server_keys_list(self) -> list[str]:
    """Consulta no servidor a lista de todos os usuários com chave cadastrada."""
    try:
      resp = self.http.get(f"{HTTP_URL}/keys/")
      if resp.status_code == 200:
        users = resp.json().get("users", [])
        return [u for u in users if u != self.user_id]
    except Exception as e:
      print(f"❌ Erro ao consultar servidor: {e}")
    return []

  def fetch_peer_key(self, peer_id: str) -> ECC.EccKey | None:
    try:
      resp = self.http.get(f"{HTTP_URL}/keys/{peer_id}")
      if resp.status_code == 200:
        raw_bytes = base64.b64decode(resp.json()["public_key"])
        return ECC.import_key(raw_bytes)
    except Exception:
      pass
    return None

  def init_session_for(self, peer_id: str) -> bool:
    """Executa ECDH + HKDF para um destinatário específico."""
    peer_pkey = self.fetch_peer_key(peer_id)
    if peer_pkey:
      from Crypto.Protocol.DH import key_agreement

      def _raw(secret: bytes) -> bytes:
        return secret

      shared_secret = key_agreement(
          eph_priv=self.private_key, eph_pub=peer_pkey, kdf=_raw
      )
      cipher_key, mac_key = self.derivator.derive(shared_secret)
      novo = peer_id not in self.sessions
      self.sessions[peer_id] = (cipher_key, mac_key)
      par = " <-> ".join(sorted([self.user_id, peer_id]))
      klog(self.user_id, f"[3. CHAVE COMPARTILHADA] Sessão par-a-par {par}", [
          f"Chave pública de '{peer_id}' obtida do servidor (fp {fp(peer_pkey.export_key(format='DER'))})",
          f"ECDH(priv {self.user_id}, pub {peer_id}) -> segredo de {len(shared_secret)} bytes",
          f"Segredo compartilhado (fp) : {fp(shared_secret)}",
          f"HKDF-SHA256 -> K_cifra Blowfish (fp) : {fp(cipher_key)}",
          f"HKDF-SHA256 -> K_mac   HMAC     (fp) : {fp(mac_key)}",
          ("Sessão NOVA neste cliente" if novo else "Sessão re-derivada")
          + " | o segredo é DETERMINÍSTICO: mesmo par de identidades => mesmo segredo",
          f"Evidência: '{peer_id}' deve exibir os MESMOS fingerprints do lado dele",
      ])
      return True
    return False

  def encrypt_for(self, recipient_id: str, message: str) -> str:
    if recipient_id not in self.sessions:
      if not self.init_session_for(recipient_id):
        raise ValueError(
            f"Não foi possível estabelecer sessão com '{recipient_id}'"
        )

    cipher_key, mac_key = self.sessions[recipient_id]
    timestamp_str = datetime.now().strftime("%H:%M:%S")

    payload_data = json.dumps({"text": message, "timestamp": timestamp_str})
    iv, ciphertext = self.cipher.encrypt(
        payload_data.encode("utf-8"), cipher_key
    )
    # R4: próximo contador deste sentido (persistido ANTES do envio)
    slot = f"{recipient_id}|{fp(mac_key)}"
    ctr = self.counters["send"].get(slot, 0) + 1
    self.counters["send"][slot] = ctr
    self._save_counters()

    tag = self.authenticator.sign(
        mac_input(self.user_id, recipient_id, ctr, iv, ciphertext), mac_key
    )
    klog(self.user_id, f"[4. CIFRANDO] para '{recipient_id}'", [
        f"Usando K_cifra {fp(cipher_key)} / K_mac {fp(mac_key)} (sessão {self.user_id}<->{recipient_id})",
        f"IV aleatório: {iv.hex()} | {len(ciphertext)} bytes cifrados | tag HMAC {tag.hex()[:16]}...",
        f"HMAC cobre: direção {self.user_id}->{recipient_id} + contador {ctr} + IV + cifra (R4)",
    ])

    packet = {
        "v": PACKET_VERSION,
        "ctr": ctr,
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }
    return base64.b64encode(json.dumps(packet).encode("utf-8")).decode("ascii")

  def decrypt_from(self, sender_id: str, payload_b64: str) -> tuple[str, str]:
    if sender_id not in self.sessions:
      if not self.init_session_for(sender_id):
        raise ValueError(
            f"Chave pública do remetente '{sender_id}' indisponível."
        )

    cipher_key, mac_key = self.sessions[sender_id]
    raw_json = base64.b64decode(payload_b64).decode("utf-8")
    packet = json.loads(raw_json)

    ctr = packet.get("ctr")
    if packet.get("v") != PACKET_VERSION or not isinstance(ctr, int) or ctr < 1:
      klog(self.user_id, f"⛔ [PACOTE RECUSADO] de '{sender_id}'", [
          f"Formato sem versão/contador válido (esperado v={PACKET_VERSION})",
      ])
      raise ValueError("pacote em formato antigo ou sem contador (R4).")

    iv = base64.b64decode(packet["iv"])
    ciphertext = base64.b64decode(packet["ciphertext"])
    tag = base64.b64decode(packet["tag"])

    # Direção: quem envia é o sender_id informado; quem recebe sou EU
    data_mac = mac_input(sender_id, self.user_id, ctr, iv, ciphertext)
    if not self.authenticator.verify(data_mac, mac_key, tag):
      klog(self.user_id, f"⛔ [AUTENTICAÇÃO FALHOU] pacote atribuído a '{sender_id}'", [
          f"HMAC não confere com a direção {sender_id}->{self.user_id} (contador {ctr})",
          "Causa provável: mensagem adulterada, chave errada ou REFLEXÃO",
          "(pacote que eu mesmo enviei, devolvido como se fosse do outro lado)",
      ])
      raise ValueError("falha de autenticação HMAC (adulterada ou refletida).")

    # Anti-replay: só DEPOIS do HMAC (um atacante não consegue avançar o contador)
    slot = f"{sender_id}|{fp(mac_key)}"
    last = self.counters["recv"].get(slot, 0)
    if ctr <= last:
      klog(self.user_id, f"⛔ [REPLAY REJEITADO] pacote de '{sender_id}'", [
          f"Contador {ctr} <= {last} (último aceito deste remetente)",
          "HMAC era válido: é uma cópia de mensagem já recebida",
      ])
      raise ValueError(f"replay detectado (contador {ctr} já aceito).")

    decrypted_bytes = self.cipher.decrypt(iv, ciphertext, cipher_key)
    self.counters["recv"][slot] = ctr
    self._save_counters()
    klog(self.user_id, f"[5. DECIFRADO] mensagem de '{sender_id}'", [
        f"HMAC válido com K_mac {fp(mac_key)} -> integridade e autenticidade OK",
        f"Direção {sender_id}->{self.user_id} confirmada | contador {ctr} > {last} (último aceito)",
        f"Decifrado com K_cifra {fp(cipher_key)} (sessão {sender_id}<->{self.user_id})",
    ])
    data = json.loads(decrypted_bytes.decode("utf-8"))
    return data["text"], data.get(
        "timestamp", datetime.now().strftime("%H:%M:%S")
    )


async def receive_loop(ws, client: ChatClient):
  async for raw_msg in ws:
    data = json.loads(raw_msg)
    event_type = data.get("type")
    now_time = datetime.now().strftime("%H:%M:%S")

    if event_type == "USER_CONNECTED":
      peer = data.get("user_id")
      if peer in client.active_recipients:
        print(
            f"\r[{now_time}] 🟢 [SISTEMA] {peer} conectou-se.\n> ",
            end="",
            flush=True,
        )
      continue

    if event_type == "USER_DISCONNECTED":
      peer = data.get("user_id")
      if peer in client.active_recipients:
        print(
            f"\r[{now_time}] 🔴 [SISTEMA] {peer} desconectou-se.\n> ",
            end="",
            flush=True,
        )
      continue

    sender = data.get("sender_id")
    encrypted_content = data.get("encrypted_content")

    if sender and encrypted_content:
      try:
        text, msg_time = client.decrypt_from(sender, encrypted_content)
        print(f"\r[{msg_time}] {sender} diz: {text}\n> ", end="", flush=True)
      except Exception as e:
        print(
            f"\r[{now_time}] ⚠️ Erro ao decifrar mensagem de {sender}: {e}\n> ",
            end="",
            flush=True,
        )


async def send_loop(ws, client: ChatClient):
  print_help()
  while True:
    input_text = await asyncio.to_thread(input, "> ")
    cmd = input_text.strip()
    if not cmd:
      continue

    # Comandos de Menu
    if cmd.startswith("/keys") or cmd.startswith("/lista"):
      users = client.fetch_server_keys_list()
      print("\n📋 [CHAVES PÚBLICAS DISPONÍVEIS NO SERVIDOR]:")
      if users:
        for u in users:
          status = "🔑 Sessão ativa" if u in client.sessions else "🌐 Disponível"
          print(f" ├─ {u} ({status})")
      else:
        print(" └─ Nenhum outro usuário cadastrado no momento.")
      print("> ", end="", flush=True)

    elif cmd.startswith("/chat "):
      targets = [t.strip() for t in cmd.split(" ")[1:] if t.strip()]
      if not targets:
        print("⚠️ Informe ao menos um destinatário. Ex: /chat bob carol")
      else:
        client.active_recipients = set(targets)
        for t in targets:
          client.init_session_for(t)
        print(
            f"💬 Conversa direcionada para: {', '.join(client.active_recipients)}"
        )
      print("> ", end="", flush=True)

    elif cmd == "/status":
      print(
          f"\n🎯 Destinatários ativos:"
          f" {', '.join(client.active_recipients) if client.active_recipients else 'Nenhum'}"
      )
      print(f"🔑 Sessões derivadas: {', '.join(client.sessions.keys())}\n> ")

    elif cmd == "/ajuda":
      print_help()

    elif cmd in ("/sair", "/exit", "/quit"):
      print("👋 Encerrando sessão...")
      sys.exit(0)

    else:
      # Envio de Mensagem (Para um ou múltiplos destinatários)
      if not client.active_recipients:
        print(
            "⚠️ Nenhum destinatário selecionado. Use '/keys' para ver a lista"
            " e '/chat <usuario>' para iniciar."
        )
        print("> ", end="", flush=True)
        continue

      now_time = datetime.now().strftime("%H:%M:%S")
      print(
          f"\033[A\r[{now_time}] {client.user_id} diz: {cmd}\n> ",
          end="",
          flush=True,
      )

      # Pairwise Fan-Out: Cifra e envia uma cópia individual para cada destinatário
      recipients = sorted(client.active_recipients)
      group_id = None
      if len(recipients) > 1:
        group_id = "grp-" + fp("|".join(sorted(recipients + [client.user_id])).encode())[:9]
        klog(client.user_id, f"[GRUPO {group_id}] Fan-out par-a-par para {len(recipients)} membros", [
            f"Membros: {', '.join(sorted(recipients + [client.user_id]))}",
            "NÃO existe chave de grupo: cada cópia usa a chave do par (remetente<->membro)",
            "Nenhum segredo novo é criado para o grupo; reutiliza as sessões já derivadas",
        ])
      for recipient in recipients:
        try:
          encrypted_content = client.encrypt_for(recipient, cmd)
          payload = {
              "recipient_id": recipient,
              "encrypted_content": encrypted_content,
          }
          if group_id:
            payload["group_id"] = group_id
            payload["group_members"] = sorted(recipients + [client.user_id])
          await ws.send(json.dumps(payload))
        except Exception as e:
          print(
              f"\n❌ Erro ao enviar para {recipient}: {e}\n> ",
              end="",
              flush=True,
          )


def print_help():
  print("\n" + "=" * 50)
  print("📌 COMANDOS DISPONÍVEIS:")
  print(" /keys                  - Lista usuários e chaves do servidor")
  print(" /chat <user1> <user2>  - Inicia chat com um ou mais destinatários")
  print(" /status                - Exibe destinatários e sessões ativas")
  print(" /ajuda                 - Exibe esta mensagem de ajuda")
  print(" /sair                  - Encerra o chat")
  print("=" * 50 + "\n")


async def main():
  if len(sys.argv) < 2:
    print("Uso: python cli_chat.py <seu_usuario>")
    print("Exemplo: python cli_chat.py alice")
    return

  user_id = sys.argv[1]
  client = ChatClient(user_id)

  print(f"🔄 Cadastrando/sincronizando chaves públicas de '{user_id}'...")
  client.deposit_public_key()

  print("🔐 Autenticando por desafio-resposta...")
  try:
    client.login()
  except PermissionError as e:
    print(f"❌ [ACESSO NEGADO] {e}")
    return
  print("✅ Autenticado.")

  try:
    async with websockets.connect(WS_URL) as ws:
      # 1ª mensagem obrigatória: o token (o servidor fecha com 4401 sem ela)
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