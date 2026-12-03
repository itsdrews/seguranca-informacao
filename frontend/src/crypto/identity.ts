import { exportPublicKey, generateKeyPair, type ECDHKeyPair } from "./ecdh";
import {
  getKeyBundle,
  publishPrekey,
  registerPublicKey,
  requestChallenge,
  setAuthToken,
  verifyChallenge,
} from "../services/api";
import { fingerprint, keyLog } from "./keyLog";
import { ecdsaSign, prekeyMessage, registrationMessage } from "./protocol";

const DB_NAME = "chat-seguro-keys";
const STORE_NAME = "identities";

// Prefixo da mensagem assinada: IDÊNTICO ao CONTEXT do auth_router.py
const AUTH_CONTEXT = "vorcar-auth-v1";

// R7: pré-chaves guardadas (a atual + 2 anteriores), igual ao CLI
const PREKEYS_KEPT = 3;

export type Prekey = { id: number; keyPair: CryptoKeyPair };

// Identidade completa: ECDH (sigilo) + ECDSA (autenticação).
// Dois pares porque a Web Crypto não deixa uma chave ECDH assinar.
export type Identity = {
  ecdh: ECDHKeyPair;
  sign: CryptoKeyPair;
};

// ---------------- base64 ----------------

export function toB64(data: ArrayBuffer | Uint8Array): string {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

export function fromB64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

// ---------------- IndexedDB ----------------

// Abre o banco local do navegador
function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);

    request.onupgradeneeded = () => {
      const db = request.result;

      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function saveIdentity(userId: string, identity: Identity): Promise<void> {
  const db = await openDatabase();

  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction(STORE_NAME, "readwrite");
      transaction.objectStore(STORE_NAME).put(identity, userId);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
    });
  } finally {
    db.close();
  }
}

/**
 * Busca a identidade salva no navegador. Registros no formato antigo
 * (só ECDH, sem par de assinatura) são tratados como inexistentes.
 */
export async function readValue<T>(key: string): Promise<T | undefined> {
  const db = await openDatabase();

  try {
    return await new Promise<T | undefined>((resolve, reject) => {
      const request = db.transaction(STORE_NAME, "readonly").objectStore(STORE_NAME).get(key);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

export async function writeValue(key: string, value: unknown): Promise<void> {
  const db = await openDatabase();

  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction(STORE_NAME, "readwrite");
      transaction.objectStore(STORE_NAME).put(value, key);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
    });
  } finally {
    db.close();
  }
}

// Pré-chaves ficam no mesmo store, sob a chave "<usuario>::prekeys"
export async function getPrekeys(userId: string): Promise<Prekey[]> {
  return (await readValue<Prekey[]>(`${userId}::prekeys`)) ?? [];
}

/** Chaves públicas próprias em DER (para o número de segurança). */
export async function ownPublicKeys(userId: string): Promise<{ ik: Uint8Array; sk: Uint8Array }> {
  const identity = await getSavedIdentity(userId);
  if (!identity) throw new Error("Identidade local não encontrada.");
  return {
    ik: new Uint8Array(await exportPublicKey(identity.ecdh.publicKey)),
    sk: new Uint8Array(await crypto.subtle.exportKey("spki", identity.sign.publicKey)),
  };
}

export async function getSavedIdentity(userId: string): Promise<Identity | null> {
  const db = await openDatabase();

  try {
    const saved = await new Promise<Partial<Identity> | undefined>((resolve, reject) => {
      const transaction = db.transaction(STORE_NAME, "readonly");
      const request = transaction.objectStore(STORE_NAME).get(userId);

      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });

    return saved?.ecdh && saved.sign ? (saved as Identity) : null;
  } finally {
    db.close();
  }
}

// ---------------- Geração de chaves ----------------

async function generateSigningKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false, // privada NÃO exportável (a pública sempre é)
    ["sign", "verify"]
  );
}

async function generateIdentity(): Promise<Identity> {
  return {
    ecdh: await generateKeyPair(),
    sign: await generateSigningKeyPair(),
  };
}

// ---------------- Desafio-resposta ----------------

// Assina AUTH_CONTEXT|userId|nonce. Os bytes precisam ser os mesmos do servidor.
async function signChallenge(
  privateKey: CryptoKey,
  userId: string,
  nonce: Uint8Array
): Promise<Uint8Array> {
  const prefix = new TextEncoder().encode(`${AUTH_CONTEXT}|${userId}|`);
  const message = new Uint8Array(prefix.length + nonce.length);
  message.set(prefix);
  message.set(nonce, prefix.length);

  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    message
  );

  return new Uint8Array(signature); // 64 bytes: r||s
}

/**
 * Prova ao servidor a posse da chave privada ECDSA e guarda o token.
 */
export async function authenticate(userId: string): Promise<string> {
  const identity = await getSavedIdentity(userId);

  if (!identity) {
    throw new Error("Nenhuma chave de assinatura para este usuário neste navegador.");
  }

  const { nonce, expires_in } = await requestChallenge(userId);
  const nonceBytes = fromB64(nonce);

  const signature = await signChallenge(identity.sign.privateKey, userId, nonceBytes);
  const token = await verifyChallenge(userId, nonce, toB64(signature));

  setAuthToken(token);

  keyLog(userId, "[AUTENTICADO] desafio-resposta concluído", [
    `Nonce recebido (fp) : ${await fingerprint(nonceBytes)} (válido ${expires_in} s, uso único)`,
    `Assinatura ECDSA    : ${signature.length} bytes (r||s)`,
    "Token de sessão     : guardado apenas em memória",
  ]);

  // R7: nova pré-chave assinada a cada login
  await rotatePrekey(userId, identity);

  return token;
}

/**
 * R7: gera e publica uma pré-chave ECDH assinada e descarta as mais antigas.
 * Mensagens cifradas com uma pré-chave descartada não podem mais ser lidas.
 */
async function rotatePrekey(userId: string, identity: Identity): Promise<void> {
  const bundle = await getKeyBundle(userId);
  const stored = await getPrekeys(userId);
  const newId = Math.max(bundle?.prekey_id ?? 0, ...stored.map((p) => p.id), 0) + 1;

  const keyPair = await generateKeyPair();
  const spkDer = new Uint8Array(await exportPublicKey(keyPair.publicKey));
  const signature = await ecdsaSign(identity.sign.privateKey, prekeyMessage(userId, newId, spkDer));

  await publishPrekey(userId, toB64(spkDer), newId, toB64(signature));

  const all = [...stored, { id: newId, keyPair }].sort((a, b) => a.id - b.id);
  const kept = all.slice(-PREKEYS_KEPT);
  const discarded = all.slice(0, -PREKEYS_KEPT).map((p) => p.id);
  await writeValue(`${userId}::prekeys`, kept);

  keyLog(userId, `[PRÉ-CHAVE ${newId} PUBLICADA] ECDH assinada (R7)`, [
    `Fingerprint       : ${await fingerprint(spkDer)}`,
    "Assinatura ECDSA  : feita com a chave de assinatura",
    `Guardadas         : ${kept.map((p) => p.id).join(", ")}`,
    discarded.length
      ? `Descartadas       : ${discarded.join(", ")} -> mensagens antigas cifradas com elas não podem mais ser lidas (sigilo futuro)`
      : "Descartadas       : nenhuma",
  ]);
}

/**
 * Cadastro: gera os dois pares, deposita as duas chaves públicas
 * e já autentica. Lança HttpError 409 se o nome estiver ocupado.
 */
export async function registerNewIdentity(userId: string): Promise<void> {
  const identity = await generateIdentity();

  const ecdhPublic = await exportPublicKey(identity.ecdh.publicKey);
  const signPublic = await crypto.subtle.exportKey("spki", identity.sign.publicKey);

  keyLog(userId, "[1. CHAVES CRIADAS] ECDH P-256 (sigilo) + ECDSA P-256 (autenticação)", [
    "Chaves privadas    : não exportáveis, ficam SOMENTE neste navegador",
    `ECDH  pública (fp) : ${await fingerprint(ecdhPublic)}`,
    `ECDSA pública (fp) : ${await fingerprint(signPublic)}`,
  ]);

  // R2: prova de posse da chave de assinatura, amarrando-a à chave ECDH
  const registrationSignature = await ecdsaSign(
    identity.sign.privateKey,
    registrationMessage(userId, new Uint8Array(ecdhPublic), new Uint8Array(signPublic))
  );

  await registerPublicKey(userId, toB64(ecdhPublic), toB64(signPublic), toB64(registrationSignature));

  // Só grava localmente DEPOIS de o servidor aceitar o cadastro
  await saveIdentity(userId, identity);

  keyLog(userId, "[2. CHAVES PÚBLICAS DEPOSITADAS] no servidor", [
    `POST /keys/${userId} -> OK`,
    "Prova de posse: assinatura de cadastro com a chave ECDSA (R2)",
  ]);

  await authenticate(userId);
}
