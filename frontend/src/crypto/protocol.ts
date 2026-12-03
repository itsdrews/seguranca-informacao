/**
 * protocol.ts - Formato das mensagens assinadas e autenticadas (protocolo v2).
 *
 * Espelho EXATO de vorcar.io/app/crypto/protocol.py: CLI e navegador
 * precisam produzir os mesmos bytes. Cada campo variável vai com prefixo
 * de 2 bytes de tamanho (field) e cada inteiro em 8 bytes big-endian (u64).
 */

export const PROTOCOL_VERSION = 2;

const REGISTER_LABEL = "vorcar-register-v1";
const PREKEY_LABEL = "vorcar-prekey-v1";
const MAC_LABEL = "vorcar-mac-v2";
const SIG_LABEL = "vorcar-msg-sig-v2";
const KDF_LABEL = "vorcar-e2e-v2";
const SAFETY_LABEL = "vorcar-safety-v1";

const encoder = new TextEncoder();

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function field(data: Uint8Array): Uint8Array {
  if (data.length > 0xffff) throw new Error("campo grande demais");
  const out = new Uint8Array(2 + data.length);
  new DataView(out.buffer).setUint16(0, data.length);
  out.set(data, 2);
  return out;
}

export function u64(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

function text(value: string): Uint8Array {
  return field(encoder.encode(value));
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data.slice()));
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** SHA-256 completo da chave pública (fixação TOFU). */
export async function fingerprintFull(der: Uint8Array): Promise<string> {
  return hex(await sha256(der));
}

// ---------------- ECDSA (r||s, 64 bytes) ----------------

export async function ecdsaSign(privateKey: CryptoKey, message: Uint8Array): Promise<Uint8Array> {
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, message.slice());
  return new Uint8Array(sig);
}

export async function ecdsaVerify(
  publicDer: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "spki", publicDer.slice(), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]
    );
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, signature.slice(), message.slice()
    );
  } catch {
    return false;
  }
}

// ---------------- R2: cadastro e pré-chave ----------------

export function registrationMessage(user: string, ikDer: Uint8Array, skDer: Uint8Array): Uint8Array {
  return concat(field(encoder.encode(REGISTER_LABEL)), text(user), field(ikDer), field(skDer));
}

export function prekeyMessage(user: string, prekeyId: number, spkDer: Uint8Array): Uint8Array {
  return concat(field(encoder.encode(PREKEY_LABEL)), text(user), u64(prekeyId), field(spkDer));
}

// ---------------- R7: derivação X3DH ----------------

function sessionInfo(sender: string, recipient: string, spkId: number, ekDer: Uint8Array): Uint8Array {
  return concat(field(encoder.encode(KDF_LABEL)), text(sender), text(recipient), u64(spkId), field(ekDer));
}

export async function ecdh(privateKey: CryptoKey, publicKey: CryptoKey): Promise<Uint8Array> {
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256);
  return new Uint8Array(bits);
}

/**
 * K_cifra (16 bytes) e K_mac (16 bytes). Mesmo HKDF do PyCryptodome com
 * num_keys=2: os 32 primeiros bytes da expansão, divididos ao meio.
 */
export async function deriveSessionKeys(
  dh1: Uint8Array, dh2: Uint8Array, dh3: Uint8Array,
  sender: string, recipient: string, spkId: number, ekDer: Uint8Array
): Promise<{ cipherKey: Uint8Array; macKey: Uint8Array }> {
  const material = await crypto.subtle.importKey("raw", concat(dh1, dh2, dh3), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: (await sha256(encoder.encode(KDF_LABEL))).slice(),
      info: sessionInfo(sender, recipient, spkId, ekDer).slice(),
    },
    material,
    256
  );
  const bytes = new Uint8Array(bits);
  return { cipherKey: bytes.slice(0, 16), macKey: bytes.slice(16, 32) };
}

// ---------------- R4: dados do HMAC ----------------

export function macInput(
  sender: string, recipient: string, ctr: number, ekDer: Uint8Array,
  spkId: number, iv: Uint8Array, ciphertext: Uint8Array
): Uint8Array {
  return concat(
    field(encoder.encode(MAC_LABEL)), text(sender), text(recipient), u64(ctr),
    field(ekDer), u64(spkId), field(iv), field(ciphertext)
  );
}

// ---------------- R5: grupo ----------------

export function sortedUnique(members: string[]): string[] {
  // Ordenação por ponto de código, igual ao sorted() do Python
  return [...new Set(members)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export async function groupId(members: string[]): Promise<string> {
  const joined = encoder.encode(sortedUnique(members).join("\n"));
  return "grp-" + hex(await sha256(joined)).slice(0, 12);
}

// ---------------- R6: assinatura do conteúdo ----------------

export function contentSignatureMessage(
  sender: string, recipient: string, msgId: string, timestamp: string,
  body: string, group = "", members: string[] = []
): Uint8Array {
  return concat(
    field(encoder.encode(SIG_LABEL)), text(sender), text(recipient), text(msgId),
    text(timestamp), text(body), text(group),
    text([...members].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).join("\n"))
  );
}

// ---------------- R3: número de segurança ----------------

export async function safetyNumber(
  userA: string, ikA: Uint8Array, skA: Uint8Array,
  userB: string, ikB: Uint8Array, skB: Uint8Array
): Promise<string> {
  const parts = [
    { name: userA, ik: ikA, sk: skA },
    { name: userB, ik: ikB, sk: skB },
  ].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const data = concat(
    field(encoder.encode(SAFETY_LABEL)),
    ...parts.flatMap((p) => [text(p.name), field(p.ik), field(p.sk)])
  );
  const number = BigInt("0x" + hex(await sha256(data))) % 10n ** 60n;
  const digits = number.toString().padStart(60, "0");
  return digits.match(/.{5}/g)!.join(" ");
}
