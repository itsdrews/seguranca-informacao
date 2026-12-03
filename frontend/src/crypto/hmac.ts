
/**
 * HMAC-SHA256
 *
 * Compatível com o hmac.py do projeto Python.
 * Assina e verifica os dados montados por macInput() em messageCrypto.ts
 * (direção + contador + IV + ciphertext — recomendação R4).
 */

// Importa a chave HMAC
async function importHmacKey(
  key: Uint8Array
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    Uint8Array.from(key),
    {
      name: "HMAC",
      hash: "SHA-256",
    },
    false,
    ["sign", "verify"]
  );
}

// Gera a assinatura HMAC
export async function signMessage(
  data: Uint8Array,
  macKey: Uint8Array
): Promise<Uint8Array> {
  const key = await importHmacKey(macKey);

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    Uint8Array.from(data)
  );

  return new Uint8Array(signature);
}

// Verifica a autenticidade da mensagem
export async function verifyMessage(
  data: Uint8Array,
  tag: Uint8Array,
  macKey: Uint8Array
): Promise<boolean> {
  const key = await importHmacKey(macKey);

  return crypto.subtle.verify(
    "HMAC",
    key,
    Uint8Array.from(tag),
    Uint8Array.from(data)
  );
}