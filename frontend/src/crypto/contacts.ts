/**
 * contacts.ts - Chaves dos contatos CERTIFICADAS pela autoridade do servidor.
 *
 * Sem nenhum passo manual: o servidor tem uma autoridade que assina (usuário,
 * chave ECDH, chave ECDSA) no cadastro e em cada troca de chaves. O navegador
 * obtém a chave pública dessa autoridade por HTTPS (com o certificado TLS
 * verificado) e:
 *   - aceita automaticamente as chaves de qualquer contato com certificado válido,
 *     inclusive depois de uma troca de chaves;
 *   - RECUSA as que não têm certificado válido (banco adulterado, servidor impostor).
 *
 * Espelho do que o CLI faz (cli_chat.py, fetch_bundle).
 */

import { API_URL, getAuthority, getKeyBundle } from "../services/api";
import { fromB64, ownPublicKeys, toB64 } from "./identity";
import { fingerprint, keyLog } from "./keyLog";
import { ecdsaVerify, fingerprintFull, keyCertificateMessage, prekeyMessage } from "./protocol";

export type ContactRecord = {
  ik: string;          // SHA-256 completo da chave ECDH certificada
  sk: string;          // SHA-256 completo da chave ECDSA certificada
  ikDer: string;       // chaves certificadas (base64 DER)
  skDer: string;
  certificadoEm: number;
  invalido?: boolean;  // o servidor entregou chaves SEM certificado válido
};

export type ContactState = "novo" | "certificado" | "invalido";

export type KeyBundle = {
  ikDer: Uint8Array;
  skDer: Uint8Array;
  spkId: number | null;
  spkDer: Uint8Array | null;
};

export class UntrustedKeyError extends Error {
  peer: string;

  constructor(peer: string) {
    super(`As chaves de '${peer}' não têm certificado válido da autoridade do servidor.`);
    this.peer = peer;
  }
}

function storageKey(user: string): string {
  return `chat-e2e-contatos:${user}`;
}

export function loadContacts(user: string): Record<string, ContactRecord> {
  try {
    return JSON.parse(localStorage.getItem(storageKey(user)) ?? "{}");
  } catch {
    return {};
  }
}

function saveContacts(user: string, contacts: Record<string, ContactRecord>): void {
  try {
    localStorage.setItem(storageKey(user), JSON.stringify(contacts));
  } catch {
    console.warn("Não foi possível salvar as chaves dos contatos.");
  }
}

export function contactState(user: string, peer: string): ContactState {
  const c = loadContacts(user)[peer];
  if (!c) return "novo";
  return c.invalido ? "invalido" : "certificado";
}

// Avisa a interface quando o estado de um contato muda
type Listener = () => void;
const listeners = new Set<Listener>();

export function onContactsChange(listener: Listener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function notify(): void {
  listeners.forEach((l) => l());
}

// ---------------- autoridade do servidor ----------------

let authorityDer: Uint8Array | null = null;

async function authority(user: string): Promise<Uint8Array> {
  if (!authorityDer) {
    const data = await getAuthority();
    authorityDer = fromB64(data.public_key);
    keyLog(user, "[AUTORIDADE DO SERVIDOR] chave obtida", [
      `Fingerprint : ${await fingerprint(authorityDer)}`,
      API_URL.startsWith("https")
        ? "Obtida por HTTPS: certificado TLS do servidor verificado pelo navegador"
        : "⚠️ Obtida SEM TLS: um intermediário poderia trocá-la",
      "Toda chave de contato precisa de um certificado desta autoridade",
    ]);
  }
  return authorityDer;
}

async function checkCertificate(
  user: string, peer: string, ikDer: Uint8Array, skDer: Uint8Array,
  certificate: string | null, certifiedAt: number | null
): Promise<number> {
  const valid =
    !!certificate &&
    Number.isSafeInteger(certifiedAt) &&
    (await ecdsaVerify(
      await authority(user),
      keyCertificateMessage(peer, ikDer, skDer, certifiedAt as number),
      fromB64(certificate)
    ));

  if (!valid) {
    keyLog(user, `⛔ [CERTIFICADO INVÁLIDO] chaves de '${peer}'`, [
      `ECDH (fp) ${await fingerprint(ikDer)} / ECDSA (fp) ${await fingerprint(skDer)}`,
      "Sem certificado válido da autoridade do servidor: chaves RECUSADAS",
      "Causa provável: banco adulterado ou servidor impostor",
    ]);
    throw new UntrustedKeyError(peer);
  }
  return certifiedAt as number;
}

/** Busca as chaves de 'peer' e só as aceita com certificado da autoridade. */
export async function fetchBundle(user: string, peer: string): Promise<KeyBundle> {
  const data = await getKeyBundle(peer);
  if (!data || !data.sign_public_key) {
    throw new Error(`Chaves de '${peer}' indisponíveis.`);
  }

  const ikDer = fromB64(data.public_key);
  const skDer = fromB64(data.sign_public_key);
  const contacts = loadContacts(user);
  const known = contacts[peer];

  let issuedAt: number;
  try {
    issuedAt = await checkCertificate(user, peer, ikDer, skDer, data.key_certificate, data.certified_at);
  } catch (err) {
    if (known && !known.invalido) {
      known.invalido = true;
      saveContacts(user, contacts);
      notify();
    }
    throw err;
  }

  const ik = await fingerprintFull(ikDer);
  const sk = await fingerprintFull(skDer);
  const emitido = new Date(issuedAt * 1000).toLocaleString("pt-BR");

  if (!known || known.ik !== ik || known.sk !== sk || known.invalido) {
    if (!known) {
      keyLog(user, `[CONTATO NOVO] '${peer}': chaves certificadas`, [
        `ECDH  (fp) : ${await fingerprint(ikDer)}`,
        `ECDSA (fp) : ${await fingerprint(skDer)}`,
        `Certificado da autoridade do servidor válido (emitido em ${emitido})`,
        `Nenhuma verificação manual: a autoridade garante que estas chaves são de '${peer}'`,
      ]);
    } else if (known.ik !== ik || known.sk !== sk) {
      keyLog(user, `🔄 [CHAVES DO CONTATO ATUALIZADAS] '${peer}'`, [
        `ECDH : ${known.ik.slice(0, 16)}… -> ${ik.slice(0, 16)}…`,
        `ECDSA: ${known.sk.slice(0, 16)}… -> ${sk.slice(0, 16)}…`,
        `Troca certificada pela autoridade do servidor (emitido em ${emitido}): aceita automaticamente`,
      ]);
    }
    contacts[peer] = { ik, sk, ikDer: toB64(ikDer), skDer: toB64(skDer), certificadoEm: issuedAt };
    saveContacts(user, contacts);
    notify();
  }

  let spkDer: Uint8Array | null = null;
  if (data.prekey_public && data.prekey_signature && data.prekey_id) {
    spkDer = fromB64(data.prekey_public);
    const valid = await ecdsaVerify(
      skDer, prekeyMessage(peer, data.prekey_id, spkDer), fromB64(data.prekey_signature)
    );
    if (!valid) {
      keyLog(user, `⛔ [PRÉ-CHAVE INVÁLIDA] '${peer}'`, [
        `Pré-chave ${data.prekey_id} sem assinatura válida da chave certificada de '${peer}'`,
        "Possível adulteração pelo servidor: sessão NÃO criada",
      ]);
      throw new Error(`Pré-chave de '${peer}' com assinatura inválida.`);
    }
  }

  return { ikDer, skDer, spkId: data.prekey_id, spkDer };
}

/** Últimas chaves certificadas vistas do contato (busca na primeira vez). */
export async function pinnedKeys(user: string, peer: string): Promise<{ ikDer: Uint8Array; skDer: Uint8Array }> {
  let c = loadContacts(user)[peer];
  if (!c || c.invalido) {
    await fetchBundle(user, peer);
    c = loadContacts(user)[peer];
  }
  return { ikDer: fromB64(c.ikDer), skDer: fromB64(c.skDer) };
}

/** Busca de novo as chaves do contato; true se mudaram (troca certificada). */
export async function refreshContact(user: string, peer: string): Promise<boolean> {
  const before = loadContacts(user)[peer];
  await fetchBundle(user, peer);
  const after = loadContacts(user)[peer];
  return !before || before.ik !== after.ik || before.sk !== after.sk;
}

/** Confere se o servidor certificou as MINHAS chaves atuais. */
export async function verifyOwnCertificate(user: string): Promise<void> {
  const data = await getKeyBundle(user);
  if (!data) return;
  const own = await ownPublicKeys(user);
  const issuedAt = await checkCertificate(user, user, own.ik, own.sk, data.key_certificate, data.certified_at);
  keyLog(user, "[MEU CERTIFICADO] chaves certificadas pela autoridade do servidor", [
    `Emitido em ${new Date(issuedAt * 1000).toLocaleString("pt-BR")} sobre ECDH ${await fingerprint(own.ik)} e ECDSA ${await fingerprint(own.sk)}`,
    "É este certificado que os contatos conferem, sem nenhum passo manual",
  ]);
}
