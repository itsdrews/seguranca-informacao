/**
 * messageCrypto.ts - Cifragem e decifragem de mensagens (protocolo v2).
 *
 *  R7 - chave de sessão por acordo X3DH: identidade + pré-chave assinada do
 *       destinatário + chave EFÊMERA do remetente (só em memória);
 *  R4 - HMAC sobre direção, contador, efêmera, pré-chave, IV e cifra;
 *       contador repetido é rejeitado;
 *  R5 - grupo e membros DENTRO da parte cifrada;
 *  R6 - assinatura ECDSA do conteúdo, também dentro da cifra;
 *  Chaves dos contatos certificadas pela autoridade do servidor (contacts.ts).
 *
 * Mesmo formato do cli_chat.py: CLI e navegador conversam entre si.
 */

import { fromB64, getPrekeys, getSavedIdentity, toB64 } from "./identity";
import { generateKeyPair, exportPublicKey, importPublicKey } from "./ecdh";
import { encryptBlowfish, decryptBlowfish } from "./blowfish";
import { signMessage, verifyMessage } from "./hmac";
import { fingerprint, keyLog } from "./keyLog";
import { fetchBundle, pinnedKeys, refreshContact } from "./contacts";
import {
  PROTOCOL_VERSION,
  contentSignatureMessage,
  deriveSessionKeys,
  ecdh,
  ecdsaSign,
  ecdsaVerify,
  groupId,
  macInput,
} from "./protocol";

export type GroupInfo = { id: string; members: string[] };

type SessionKeys = { cipherKey: Uint8Array; macKey: Uint8Array };
type SendSession = SessionKeys & { ekDer: Uint8Array; spkId: number };

// Sessões em memória: somem ao recarregar a página (a efêmera também)
const sendSessions = new Map<string, SendSession>();
const recvSessions = new Map<string, SessionKeys>();

/** O contato publicou nova pré-chave: a próxima mensagem abre sessão nova. */
export function forgetSendSession(currentUser: string, peer: string): boolean {
  return sendSessions.delete(`${currentUser}|${peer}`);
}

export function forgetSessions(currentUser: string, peer: string): void {
  sendSessions.delete(`${currentUser}|${peer}`);
  for (const key of [...recvSessions.keys()]) {
    if (key.startsWith(`${currentUser}|${peer}|`)) recvSessions.delete(key);
  }
}

// ---------------- R4: contadores ----------------

// send["dest|fp(K_mac)"] = último ENVIADO; recv["rem|fp(K_mac)"] = último ACEITO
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

// Fila única: cifragens e decifragens em ordem de chegada (contadores em ordem)
let queue: Promise<unknown> = Promise.resolve();

function serialized<T>(task: () => Promise<T>): Promise<T> {
  const run = queue.then(task, task);
  queue = run.catch(() => undefined);
  return run;
}

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------- R7: sessões ----------------

/** Sessão remetente -> destinatário. refresh = consulta o servidor de novo. */
async function ensureSendSession(currentUser: string, peer: string, refresh = false): Promise<SendSession> {
  const key = `${currentUser}|${peer}`;
  const cached = sendSessions.get(key);
  if (cached && !refresh) return cached;

  const identity = await getSavedIdentity(currentUser);
  if (!identity) throw new Error("Identidade local não encontrada.");

  const bundle = await fetchBundle(currentUser, peer);
  if (!bundle.spkDer || !bundle.spkId) {
    throw new Error(`'${peer}' ainda não publicou pré-chave (precisa fazer login).`);
  }
  if (cached && cached.spkId === bundle.spkId) return cached;

  const ek = await generateKeyPair(); // efêmera: privada não exportável, só em memória
  const ekDer = new Uint8Array(await exportPublicKey(ek.publicKey));
  const peerIk = await importPublicKey(bundle.ikDer.slice().buffer);
  const peerSpk = await importPublicKey(bundle.spkDer.slice().buffer);

  const dh1 = await ecdh(identity.ecdh.privateKey, peerSpk);
  const dh2 = await ecdh(ek.privateKey, peerIk);
  const dh3 = await ecdh(ek.privateKey, peerSpk);
  const keys = await deriveSessionKeys(dh1, dh2, dh3, currentUser, peer, bundle.spkId, ekDer);

  const session = { ...keys, ekDer, spkId: bundle.spkId };
  sendSessions.set(key, session);

  const secret = new Uint8Array([...dh1, ...dh2, ...dh3]);
  keyLog(currentUser, `[3. CHAVE COMPARTILHADA] sessão ${currentUser} -> ${peer} (X3DH, R7)`, [
    `Pré-chave de '${peer}': id ${bundle.spkId} (fp ${await fingerprint(bundle.spkDer)}), assinatura ✅`,
    `Chave EFÊMERA nova  : fp ${await fingerprint(ekDer)} (só em memória)`,
    "DH1 = ECDH(IK próprio, SPK dele) | DH2 = ECDH(EK, IK dele) | DH3 = ECDH(EK, SPK dele)",
    `Segredo DH1‖DH2‖DH3 (fp) : ${await fingerprint(secret)}`,
    `HKDF (salt + info ${currentUser}->${peer}) -> K_cifra ${await fingerprint(keys.cipherKey)} / K_mac ${await fingerprint(keys.macKey)}`,
    "O segredo é NOVO a cada carregamento da página (nova efêmera) -> sigilo futuro",
  ]);
  return session;
}

/** Usada ao abrir uma conversa: pega a pré-chave mais recente do contato. */
export function refreshSession(currentUser: string, peer: string): Promise<void> {
  return serialized(async () => {
    await ensureSendSession(currentUser, peer, true);
  });
}

async function recvSession(
  currentUser: string, sender: string, ekDer: Uint8Array, spkId: number
): Promise<SessionKeys> {
  const key = `${currentUser}|${sender}|${await fingerprint(ekDer)}|${spkId}`;
  const cached = recvSessions.get(key);
  if (cached) return cached;

  const identity = await getSavedIdentity(currentUser);
  if (!identity) throw new Error("Identidade local não encontrada.");

  const prekeys = await getPrekeys(currentUser);
  const spk = prekeys.find((p) => p.id === spkId);
  if (!spk) {
    keyLog(currentUser, `⛔ [PRÉ-CHAVE ${spkId} INDISPONÍVEL] mensagem de '${sender}'`, [
      `Pré-chaves guardadas: ${prekeys.map((p) => p.id).join(", ") || "nenhuma"}`,
      "Descartada ou desconhecida: a mensagem não pode ser decifrada (sigilo futuro)",
    ]);
    throw new Error(`Pré-chave ${spkId} indisponível.`);
  }

  const { ikDer } = await pinnedKeys(currentUser, sender);
  const senderIk = await importPublicKey(ikDer.slice().buffer);
  const ek = await importPublicKey(ekDer.slice().buffer);

  const dh1 = await ecdh(spk.keyPair.privateKey, senderIk);
  const dh2 = await ecdh(identity.ecdh.privateKey, ek);
  const dh3 = await ecdh(spk.keyPair.privateKey, ek);
  const keys = await deriveSessionKeys(dh1, dh2, dh3, sender, currentUser, spkId, ekDer);
  recvSessions.set(key, keys);

  keyLog(currentUser, `[3. CHAVE COMPARTILHADA] sessão ${sender} -> ${currentUser} (X3DH, R7)`, [
    `Efêmera de '${sender}': fp ${await fingerprint(ekDer)} | minha pré-chave: id ${spkId}`,
    `Segredo DH1‖DH2‖DH3 (fp) : ${await fingerprint(new Uint8Array([...dh1, ...dh2, ...dh3]))}`,
    `HKDF -> K_cifra ${await fingerprint(keys.cipherKey)} / K_mac ${await fingerprint(keys.macKey)}`,
    `Evidência: mesmos fingerprints exibidos por '${sender}' ao cifrar`,
  ]);
  return keys;
}

// ---------------- Envio ----------------

export function encryptMessage(
  currentUser: string,
  recipient: string,
  text: string,
  group: GroupInfo | null = null,
  msgId: string = crypto.randomUUID().replace(/-/g, "")
): Promise<string> {
  return serialized(() => encryptNow(currentUser, recipient, text, group, msgId));
}

async function encryptNow(
  currentUser: string, recipient: string, text: string,
  group: GroupInfo | null, msgId: string
): Promise<string> {
  const identity = await getSavedIdentity(currentUser);
  if (!identity) throw new Error("Identidade local não encontrada.");

  const session = await ensureSendSession(currentUser, recipient);
  const { cipherKey, macKey } = session;

  const timestamp = new Date().toLocaleTimeString("pt-BR", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  });

  // R6: assinatura do conteúdo, DENTRO da cifra
  const signature = await ecdsaSign(
    identity.sign.privateKey,
    contentSignatureMessage(currentUser, recipient, msgId, timestamp, text, group?.id ?? "", group?.members ?? [])
  );
  const inner = JSON.stringify({ text, timestamp, msg_id: msgId, group, sig: toB64(signature) });
  const { iv, ciphertext } = encryptBlowfish(inner, cipherKey);

  // R4: próximo contador deste sentido, persistido antes do envio
  const slot = `${recipient}|${await fingerprint(macKey)}`;
  const counters = loadCounters(currentUser);
  const ctr = (counters.send[slot] ?? 0) + 1;
  counters.send[slot] = ctr;
  saveCounters(currentUser, counters);

  const tag = await signMessage(
    macInput(currentUser, recipient, ctr, session.ekDer, session.spkId, iv, ciphertext),
    macKey
  );

  keyLog(currentUser, `[4. CIFRANDO] para '${recipient}'`, [
    `K_cifra ${await fingerprint(cipherKey)} / K_mac ${await fingerprint(macKey)} | contador ${ctr}`,
    `IV ${hexOf(iv)} | ${ciphertext.length} bytes cifrados`,
    `Assinatura ECDSA do conteúdo (R6): ${signature.length} bytes, vai DENTRO da cifra`,
    ...(group ? [`Grupo ${group.id} (R5): membros dentro da cifra`] : []),
  ]);

  const packet = {
    v: PROTOCOL_VERSION,
    ctr,
    ek: toB64(session.ekDer),
    spk_id: session.spkId,
    iv: toB64(iv),
    ciphertext: toB64(ciphertext),
    tag: toB64(tag),
  };
  return toB64(new TextEncoder().encode(JSON.stringify(packet)));
}

// ---------------- Recebimento ----------------

export type DecryptedMessage = { text: string; timestamp: string; group: GroupInfo | null };

export function decryptMessage(
  currentUser: string,
  sender: string,
  encryptedContent: string
): Promise<DecryptedMessage> {
  return serialized(() => decryptNow(currentUser, sender, encryptedContent));
}

function reject(user: string, title: string, lines: string[], error: string): never {
  keyLog(user, `⛔ ${title}`, lines);
  throw new Error(error);
}

async function decryptNow(
  currentUser: string, sender: string, encryptedContent: string, retry = true
): Promise<DecryptedMessage> {
  const packet = JSON.parse(new TextDecoder().decode(fromB64(encryptedContent)));
  const { ctr, spk_id: spkId } = packet;

  if (
    packet.v !== PROTOCOL_VERSION || !Number.isSafeInteger(ctr) || ctr < 1 ||
    !Number.isSafeInteger(spkId) || typeof packet.ek !== "string"
  ) {
    reject(currentUser, `[PACOTE RECUSADO] de '${sender}'`, [
      `Formato antigo ou incompleto (esperado v=${PROTOCOL_VERSION} com ctr, ek, spk_id)`,
    ], "Pacote em formato antigo ou incompleto.");
  }

  const ekDer = fromB64(packet.ek);
  const iv = fromB64(packet.iv);
  const ciphertext = fromB64(packet.ciphertext);
  const tag = fromB64(packet.tag);
  const { cipherKey, macKey } = await recvSession(currentUser, sender, ekDer, spkId);

  // R4: direção e contador no HMAC
  const valid = await verifyMessage(
    macInput(sender, currentUser, ctr, ekDer, spkId, iv, ciphertext), tag, macKey
  );
  if (!valid) {
    // O remetente pode ter trocado de chaves enquanto eu estava offline:
    // se o servidor tiver chaves novas CERTIFICADAS, atualiza e tenta de novo
    if (retry && (await refreshContact(currentUser, sender).catch(() => false))) {
      forgetSessions(currentUser, sender);
      return decryptNow(currentUser, sender, encryptedContent, false);
    }
    reject(currentUser, `[AUTENTICAÇÃO FALHOU] pacote atribuído a '${sender}'`, [
      `HMAC não confere com a direção ${sender}->${currentUser} (contador ${ctr})`,
      "Causa provável: adulteração, chave errada ou REFLEXÃO",
    ], "HMAC inválido: mensagem adulterada ou refletida.");
  }

  const slot = `${sender}|${await fingerprint(macKey)}`;
  const last = loadCounters(currentUser).recv[slot] ?? 0;
  if (ctr <= last) {
    reject(currentUser, `[REPLAY REJEITADO] pacote de '${sender}'`, [
      `Contador ${ctr} <= ${last} (último aceito nesta sessão)`,
      "HMAC era válido: é uma cópia de mensagem já recebida",
    ], `Replay detectado (contador ${ctr} já aceito).`);
  }

  const inner = JSON.parse(decryptBlowfish(iv, ciphertext, cipherKey));
  const text: string = inner.text;
  const timestamp: string = inner.timestamp;
  const msgId: string = inner.msg_id;
  const group: GroupInfo | null = inner.group ?? null;

  // R5: membros autenticados (vieram dentro da cifra)
  if (group) {
    const members = group.members ?? [];
    if (!members.includes(currentUser) || !members.includes(sender) || group.id !== (await groupId(members))) {
      reject(currentUser, `[GRUPO INVÁLIDO] mensagem de '${sender}'`, [
        `Grupo ${group.id} com membros ${members.join(", ")}`,
        "Remetente ou destinatário fora da lista, ou id não corresponde aos membros",
      ], "Grupo inconsistente.");
    }
  }

  // R6: assinatura do conteúdo com a chave de assinatura FIXADA do remetente
  const { skDer } = await pinnedKeys(currentUser, sender);
  const signed = contentSignatureMessage(
    sender, currentUser, msgId, timestamp, text, group?.id ?? "", group?.members ?? []
  );
  if (!(await ecdsaVerify(skDer, signed, fromB64(inner.sig ?? "")))) {
    reject(currentUser, `[ASSINATURA INVÁLIDA] mensagem de '${sender}'`, [
      `A assinatura do conteúdo não confere com a chave ECDSA de '${sender}' (fp ${await fingerprint(skDer)})`,
      "Mensagem descartada: autoria não comprovada (R6)",
    ], "Assinatura do conteúdo inválida.");
  }

  // Tudo conferido: só agora o contador avança
  const counters = loadCounters(currentUser);
  counters.recv[slot] = ctr;
  saveCounters(currentUser, counters);

  keyLog(currentUser, `[5. DECIFRADO] mensagem de '${sender}'`, [
    `HMAC válido (K_mac ${await fingerprint(macKey)}) | direção ${sender}->${currentUser} | contador ${ctr} > ${last}`,
    `Assinatura ECDSA de '${sender}' válida (fp ${await fingerprint(skDer)}) -> autoria comprovada (R6)`,
    ...(group ? [`Grupo ${group.id} autenticado: ${group.members.join(", ")} (R5)`] : []),
    `Evidência (R6): msg_id ${msgId}, assinatura ${inner.sig}`,
  ]);

  return { text, timestamp, group };
}
