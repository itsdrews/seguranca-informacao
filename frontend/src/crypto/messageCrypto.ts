
import { getSavedIdentity } from "./identity";
import { importPublicKey, deriveSharedSecret } from "./ecdh";
import { deriveKeys } from "./kdf";
import { encryptBlowfish, decryptBlowfish } from "./blowfish";
import { signMessage, verifyMessage } from "./hmac";
import { getPublicKey } from "../services/api";
import { fingerprint, keyLog } from "./keyLog";

// ---------------- R4: direção + contador no HMAC ----------------

// Iguais a PACKET_VERSION / MAC_LABEL do cli_chat.py
const PACKET_VERSION = 1;
const MAC_LABEL = "chat-e2e-mac-v1";

// Campo com prefixo de 2 bytes de tamanho (evita ambiguidade entre campos)
function field(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(2 + bytes.length);
  new DataView(out.buffer).setUint16(0, bytes.length);
  out.set(bytes, 2);
  return out;
}

// Dados autenticados: rótulo | remetente | destinatário | contador | IV | cifra.
// Um pacote refletido (direção trocada) ou repetido (contador antigo) não passa.
function macInput(
  sender: string,
  recipient: string,
  ctr: number,
  iv: Uint8Array,
  ciphertext: Uint8Array
): Uint8Array {
  const enc = new TextEncoder();
  const ctrBytes = new Uint8Array(8);
  new DataView(ctrBytes.buffer).setBigUint64(0, BigInt(ctr));

  const parts = [
    field(enc.encode(MAC_LABEL)),
    field(enc.encode(sender)),
    field(enc.encode(recipient)),
    ctrBytes,
    iv,
    ciphertext,
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

// Contadores por sentido, persistidos no navegador:
// send["dest|fp(K_mac)"] = último ENVIADO; recv["rem|fp(K_mac)"] = último ACEITO.
// Indexar pela chave de sessão faz os contadores recomeçarem sozinhos quando
// uma das identidades muda (pacotes antigos já falham no HMAC).
type Counters = { send: Record<string, number>; recv: Record<string, number> };

function countersKey(user: string): string {
  return `chat-e2e-counters:${user}`;
}

function loadCounters(user: string): Counters {
  try {
    const raw = localStorage.getItem(countersKey(user));
    if (raw) {
      const data = JSON.parse(raw);
      return { send: data.send ?? {}, recv: data.recv ?? {} };
    }
  } catch {
    // armazenamento indisponível ou corrompido: recomeça do zero
  }
  return { send: {}, recv: {} };
}

function saveCounters(user: string, counters: Counters): void {
  try {
    localStorage.setItem(countersKey(user), JSON.stringify(counters));
  } catch {
    console.warn("Não foi possível persistir os contadores anti-replay.");
  }
}

// Fila única: cifragens e decifragens rodam em ordem de chegada, para que
// os contadores sigam a ordem real de envio e recebimento.
let queue: Promise<unknown> = Promise.resolve();

function serialized<T>(task: () => Promise<T>): Promise<T> {
  const run = queue.then(task, task);
  queue = run.catch(() => undefined);
  return run;
}

// Converte bytes para Base64
function toBase64(bytes: Uint8Array): string {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

// Converte Base64 para bytes
function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

// Obtém as chaves compartilhadas com outro usuário
async function getSessionKeys(
  currentUser: string,
  peerUser: string
) {
  const identity = await getSavedIdentity(currentUser);

  if (!identity) {
    throw new Error("Identidade local não encontrada.");
  }

  const peerKeyBase64 = await getPublicKey(peerUser);

  if (!peerKeyBase64) {
    throw new Error("Chave pública do destinatário indisponível.");
  }

  const peerKeyBytes = fromBase64(peerKeyBase64);
  const peerPublicKey = await importPublicKey(peerKeyBytes.buffer);

  const sharedSecret = await deriveSharedSecret(
    identity.ecdh.privateKey,
    peerPublicKey
  );

  const keys = await deriveKeys(sharedSecret);
  const pair = [currentUser, peerUser].sort().join(" <-> ");
  const cacheKey = `${currentUser}|${peerUser}`;

  // Loga a derivação apenas na primeira vez por par (evita poluir o console)
  if (!loggedSessions.has(cacheKey)) {
    loggedSessions.add(cacheKey);
    keyLog(currentUser, `[3. CHAVE COMPARTILHADA] Sessão par-a-par ${pair}`, [
      `Chave pública de '${peerUser}' obtida do servidor (fp ${await fingerprint(peerKeyBytes)})`,
      `ECDH(priv ${currentUser}, pub ${peerUser}) -> segredo de ${sharedSecret.byteLength} bytes`,
      `Segredo compartilhado (fp) : ${await fingerprint(sharedSecret)}`,
      `HKDF-SHA256 -> K_cifra Blowfish (fp) : ${await fingerprint(keys.cipherKey)}`,
      `HKDF-SHA256 -> K_mac   HMAC     (fp) : ${await fingerprint(keys.macKey)}`,
      "O segredo é DETERMINÍSTICO: mesmo par de identidades => mesmo segredo",
      `Evidência: '${peerUser}' deve exibir os MESMOS fingerprints do lado dele`,
    ]);
  }

  return keys;
}

const loggedSessions = new Set<string>();

// Criptografa uma mensagem antes do envio
export function encryptMessage(
  currentUser: string,
  recipient: string,
  text: string
): Promise<string> {
  return serialized(() => encryptNow(currentUser, recipient, text));
}

async function encryptNow(
  currentUser: string,
  recipient: string,
  text: string
): Promise<string> {
  const { cipherKey, macKey } = await getSessionKeys(
    currentUser,
    recipient
  );

  const timestamp = new Date().toLocaleTimeString("pt-BR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });

  const plaintext = JSON.stringify({
    text,
    timestamp,
  });

  const { iv, ciphertext } = encryptBlowfish(
    plaintext,
    cipherKey
  );

  // Próximo contador deste sentido, persistido antes do envio
  const slot = `${recipient}|${await fingerprint(macKey)}`;
  const counters = loadCounters(currentUser);
  const ctr = (counters.send[slot] ?? 0) + 1;
  counters.send[slot] = ctr;
  saveCounters(currentUser, counters);

  const tag = await signMessage(
    macInput(currentUser, recipient, ctr, iv, ciphertext),
    macKey
  );

  keyLog(currentUser, `[4. CIFRANDO] para '${recipient}'`, [
    `Usando K_cifra ${await fingerprint(cipherKey)} / K_mac ${await fingerprint(macKey)} (sessão ${currentUser}<->${recipient})`,
    `IV aleatório: ${Array.from(iv, (b) => b.toString(16).padStart(2, "0")).join("")} | ${ciphertext.length} bytes cifrados`,
    `HMAC cobre: direção ${currentUser}->${recipient} + contador ${ctr} + IV + cifra (R4)`,
  ]);

  const packet = {
    v: PACKET_VERSION,
    ctr,
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
    tag: toBase64(tag),
  };

  // Formato esperado pelo cliente Python
  return toBase64(
    new TextEncoder().encode(JSON.stringify(packet))
  );
}

// Verifica e descriptografa uma mensagem recebida
export function decryptMessage(
  currentUser: string,
  sender: string,
  encryptedContent: string
): Promise<{ text: string; timestamp: string }> {
  return serialized(() => decryptNow(currentUser, sender, encryptedContent));
}

async function decryptNow(
  currentUser: string,
  sender: string,
  encryptedContent: string
): Promise<{ text: string; timestamp: string }> {
  const { cipherKey, macKey } = await getSessionKeys(
    currentUser,
    sender
  );

  const packetBytes = fromBase64(encryptedContent);
  const packet = JSON.parse(
    new TextDecoder().decode(packetBytes)
  );

  const ctr = packet.ctr;

  if (packet.v !== PACKET_VERSION || !Number.isSafeInteger(ctr) || ctr < 1) {
    keyLog(currentUser, `⛔ [PACOTE RECUSADO] de '${sender}'`, [
      `Formato sem versão/contador válido (esperado v=${PACKET_VERSION})`,
    ]);
    throw new Error("Pacote em formato antigo ou sem contador (R4).");
  }

  const iv = fromBase64(packet.iv);
  const ciphertext = fromBase64(packet.ciphertext);
  const tag = fromBase64(packet.tag);

  const slot = `${sender}|${await fingerprint(macKey)}`;

  // Direção: quem envia é o sender informado; quem recebe sou eu
  const valid = await verifyMessage(
    macInput(sender, currentUser, ctr, iv, ciphertext),
    tag,
    macKey
  );

  if (!valid) {
    keyLog(currentUser, `⛔ [AUTENTICAÇÃO FALHOU] pacote atribuído a '${sender}'`, [
      `HMAC não confere com a direção ${sender}->${currentUser} (contador ${ctr})`,
      "Causa provável: mensagem adulterada, chave errada ou REFLEXÃO",
      "(pacote que eu mesmo enviei, devolvido como se fosse do outro lado)",
    ]);
    throw new Error("HMAC inválido: mensagem adulterada ou refletida.");
  }

  // Anti-replay: só depois do HMAC, para ninguém avançar o contador
  const counters = loadCounters(currentUser);
  const last = counters.recv[slot] ?? 0;

  if (ctr <= last) {
    keyLog(currentUser, `⛔ [REPLAY REJEITADO] pacote de '${sender}'`, [
      `Contador ${ctr} <= ${last} (último aceito deste remetente)`,
      "HMAC era válido: é uma cópia de mensagem já recebida",
    ]);
    throw new Error(`Replay detectado (contador ${ctr} já aceito).`);
  }

  const plaintext = decryptBlowfish(
    iv,
    ciphertext,
    cipherKey
  );

  counters.recv[slot] = ctr;
  saveCounters(currentUser, counters);

  keyLog(currentUser, `[5. DECIFRADO] mensagem de '${sender}'`, [
    `HMAC válido com K_mac ${await fingerprint(macKey)} -> integridade e autenticidade OK`,
    `Direção ${sender}->${currentUser} confirmada | contador ${ctr} > ${last} (último aceito)`,
    `Decifrado com K_cifra ${await fingerprint(cipherKey)} (sessão ${sender}<->${currentUser})`,
  ]);

  const message = JSON.parse(plaintext);

  return {
    text: message.text,
    timestamp: message.timestamp,
  };
}
