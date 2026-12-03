/**
 * contacts.ts - Fixação das chaves dos contatos (TOFU) e número de segurança (R3).
 *
 * Na primeira conversa, as chaves públicas do contato (identidade ECDH e
 * assinatura ECDSA) são FIXADAS neste navegador. Se o servidor passar a
 * entregar chaves diferentes, o contato fica BLOQUEADO até o usuário
 * confirmar a troca por outro canal ("Confiar na nova chave").
 * Espelho do que o CLI faz em <usuario>_contatos.json.
 */

import { getKeyBundle } from "../services/api";
import { fromB64, ownPublicKeys, toB64 } from "./identity";
import { fingerprint, keyLog } from "./keyLog";
import { ecdsaVerify, fingerprintFull, prekeyMessage, safetyNumber } from "./protocol";

export type ContactRecord = {
  ik: string;          // SHA-256 completo da chave ECDH fixada
  sk: string;          // SHA-256 completo da chave ECDSA fixada
  ikDer: string;       // chaves fixadas (base64 DER)
  skDer: string;
  verificado: boolean;
  alterado: boolean;   // o servidor entregou chaves diferentes das fixadas
  fixadoEm: string;
};

export type ContactState = "novo" | "nao-verificado" | "verificado" | "alterado";

export type KeyBundle = {
  ikDer: Uint8Array;
  skDer: Uint8Array;
  spkId: number | null;
  spkDer: Uint8Array | null;
};

export class KeyChangedError extends Error {
  peer: string;

  constructor(peer: string) {
    super(`A chave de '${peer}' mudou. Confirme por outro canal antes de confiar.`);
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
    console.warn("Não foi possível salvar as chaves fixadas dos contatos.");
  }
}

export function contactState(user: string, peer: string): ContactState {
  const c = loadContacts(user)[peer];
  if (!c) return "novo";
  if (c.alterado) return "alterado";
  return c.verificado ? "verificado" : "nao-verificado";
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

/**
 * Busca as chaves de 'peer' no servidor e confere com as fixadas.
 * trustNew = true re-fixa as chaves atuais (usuário confirmou a troca).
 */
export async function fetchBundle(user: string, peer: string, trustNew = false): Promise<KeyBundle> {
  const data = await getKeyBundle(peer);
  if (!data || !data.sign_public_key) {
    throw new Error(`Chaves de '${peer}' indisponíveis.`);
  }

  const ikDer = fromB64(data.public_key);
  const skDer = fromB64(data.sign_public_key);
  const ik = await fingerprintFull(ikDer);
  const sk = await fingerprintFull(skDer);

  const contacts = loadContacts(user);
  const pinned = contacts[peer];

  if (!pinned || trustNew) {
    contacts[peer] = {
      ik, sk, ikDer: toB64(ikDer), skDer: toB64(skDer),
      verificado: false, alterado: false, fixadoEm: new Date().toISOString(),
    };
    saveContacts(user, contacts);
    notify();
    keyLog(user, `[CONTATO ${pinned ? "RE-FIXADO" : "NOVO"}] '${peer}' (R3)`, [
      `ECDH  (fp) : ${await fingerprint(ikDer)}`,
      `ECDSA (fp) : ${await fingerprint(skDer)}`,
      "Chaves FIXADAS neste navegador (não verificadas). Use \"Verificar\" para comparar o número de segurança",
    ]);
  } else if (pinned.ik !== ik || pinned.sk !== sk) {
    if (!pinned.alterado) {
      pinned.alterado = true;
      saveContacts(user, contacts);
      notify();
    }
    keyLog(user, `⚠️ [CHAVE DE CONTATO MUDOU] '${peer}' (R3)`, [
      `Fixada  : ECDH ${pinned.ik.slice(0, 16)}… / ECDSA ${pinned.sk.slice(0, 16)}…`,
      `Servidor: ECDH ${ik.slice(0, 16)}… / ECDSA ${sk.slice(0, 16)}…`,
      "Envio e recebimento BLOQUEADOS para este contato",
    ]);
    throw new KeyChangedError(peer);
  } else if (pinned.alterado) {
    throw new KeyChangedError(peer);
  }

  let spkDer: Uint8Array | null = null;
  if (data.prekey_public && data.prekey_signature && data.prekey_id) {
    spkDer = fromB64(data.prekey_public);
    const valid = await ecdsaVerify(
      skDer, prekeyMessage(peer, data.prekey_id, spkDer), fromB64(data.prekey_signature)
    );
    if (!valid) {
      keyLog(user, `⛔ [PRÉ-CHAVE INVÁLIDA] '${peer}'`, [
        `Pré-chave ${data.prekey_id} sem assinatura válida da chave fixada de '${peer}'`,
        "Possível adulteração pelo servidor: sessão NÃO criada",
      ]);
      throw new Error(`Pré-chave de '${peer}' com assinatura inválida.`);
    }
  }

  return { ikDer, skDer, spkId: data.prekey_id, spkDer };
}

/** Chaves FIXADAS do contato; na primeira vez busca e fixa (TOFU). */
export async function pinnedKeys(user: string, peer: string): Promise<{ ikDer: Uint8Array; skDer: Uint8Array }> {
  let c = loadContacts(user)[peer];
  if (!c) {
    await fetchBundle(user, peer);
    c = loadContacts(user)[peer];
  }
  if (c.alterado) throw new KeyChangedError(peer);
  return { ikDer: fromB64(c.ikDer), skDer: fromB64(c.skDer) };
}

export async function trustContact(user: string, peer: string): Promise<void> {
  await fetchBundle(user, peer, true);
}

export function confirmContact(user: string, peer: string): void {
  const contacts = loadContacts(user);
  if (!contacts[peer]) throw new Error(`'${peer}' ainda não foi fixado.`);
  contacts[peer].verificado = true;
  saveContacts(user, contacts);
  notify();
  keyLog(user, `✅ [CONTATO VERIFICADO] '${peer}' (R3)`, [
    "Número de segurança conferido pelos dois lados fora do sistema",
  ]);
}

export async function contactSafetyNumber(user: string, peer: string): Promise<string> {
  const own = await ownPublicKeys(user);
  const theirs = await pinnedKeys(user, peer);
  return safetyNumber(user, own.ik, own.sk, peer, theirs.ikDer, theirs.skDer);
}
