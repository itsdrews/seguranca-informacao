/**
 * historyStore.ts - Histórico de conversas guardado NO NAVEGADOR.
 *
 * Com criptografia ponta a ponta e sigilo futuro, o servidor não consegue (e
 * não deve conseguir) devolver um histórico legível: as chaves de sessão e as
 * efêmeras não existem mais depois da conversa. Por isso cada cliente guarda o
 * próprio histórico, como fazem os mensageiros E2E.
 *
 * Proteção em repouso: o histórico fica cifrado com AES-GCM no IndexedDB, com
 * uma chave NÃO exportável gerada para cada usuário (fica no mesmo banco, mas
 * o JavaScript não consegue extrair o valor dela).
 */

import type { Message } from "../components/MessageBubble";
import { readValue, writeValue } from "./identity";
import { keyLog } from "./keyLog";

export type ChatHistory = {
  messages: Record<string, Message[]>;
  groups: Record<string, string[]>;
};

type StoredHistory = { iv: Uint8Array; data: ArrayBuffer };

const MAX_PER_CONVERSATION = 500;

async function historyKey(user: string): Promise<CryptoKey> {
  const saved = await readValue<CryptoKey>(`${user}::history-key`);
  if (saved) return saved;

  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  await writeValue(`${user}::history-key`, key);
  return key;
}

export async function loadHistory(user: string): Promise<ChatHistory> {
  const empty: ChatHistory = { messages: {}, groups: {} };
  const stored = await readValue<StoredHistory>(`${user}::history`);
  if (!stored) return empty;

  try {
    const key = await historyKey(user);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: stored.iv.slice() }, key, stored.data);
    const history = JSON.parse(new TextDecoder().decode(plain)) as ChatHistory;
    const total = Object.values(history.messages).reduce((n, list) => n + list.length, 0);
    keyLog(user, "[HISTÓRICO LOCAL] restaurado do navegador", [
      `${total} mensagem(ns) em ${Object.keys(history.messages).length} conversa(s)`,
      "Cifrado em repouso com AES-GCM (chave não exportável no IndexedDB)",
    ]);
    return { messages: history.messages ?? {}, groups: history.groups ?? {} };
  } catch (err) {
    console.warn("Histórico local ilegível (chave diferente ou dados corrompidos):", err);
    return empty;
  }
}

export async function saveHistory(user: string, history: ChatHistory): Promise<void> {
  const trimmed: ChatHistory = {
    groups: history.groups,
    messages: Object.fromEntries(
      Object.entries(history.messages).map(([id, list]) => [id, list.slice(-MAX_PER_CONVERSATION)])
    ),
  };
  const key = await historyKey(user);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(JSON.stringify(trimmed))
  );
  await writeValue(`${user}::history`, { iv, data } satisfies StoredHistory);
}
