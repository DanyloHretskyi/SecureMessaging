
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface AesSession {
  key: CryptoKey;
  keyBase64: string;
  ivBase64: string;
}

function toBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  const binary = atob(value);

  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function combine(...arrays: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(
    arrays.reduce((total, array) => total + array.length, 0)
  );

  let offset = 0;

  for (const array of arrays) {
    result.set(array, offset);
    offset += array.length;
  }

  return result;
}

export async function generateAesKey(): Promise<AesSession> {
  const key = await crypto.subtle.generateKey(
    {
      name: 'AES-CBC',
      length: 256,
    },
    true,
    ['encrypt', 'decrypt']
  );

  const rawKey = new Uint8Array(
    await crypto.subtle.exportKey('raw', key)
  );

  const iv = crypto.getRandomValues(new Uint8Array(16));

  return {
    key,
    keyBase64: toBase64(rawKey),
    ivBase64: toBase64(iv),
  };
}

export async function calculateSha256(
  message: string
): Promise<string> {
  const hash = await crypto.subtle.digest(
    'SHA-256',
    toBuffer(encoder.encode(message))
  );

  return toBase64(new Uint8Array(hash));
}

export async function encryptSessionData(
  publicKeyBase64: string,
  session: AesSession
): Promise<string> {
  const publicKey = await crypto.subtle.importKey(
    'spki',
    toBuffer(fromBase64(publicKeyBase64)),
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    false,
    ['encrypt']
  );

  const sessionData = JSON.stringify({
    Key: session.keyBase64,
    IV: session.ivBase64,
  });

  const encrypted = await crypto.subtle.encrypt(
    { name: 'RSA-OAEP' },
    publicKey,
    toBuffer(encoder.encode(sessionData))
  );

  return toBase64(new Uint8Array(encrypted));
}

async function createHmacKey(
  session: AesSession
): Promise<CryptoKey> {
  const rawKey = fromBase64(session.keyBase64);

  const derivationKey = await crypto.subtle.importKey(
    'raw',
    toBuffer(rawKey),
    {
      name: 'HMAC',
      hash: 'SHA-256',
    },
    false,
    ['sign']
  );

  const derivedKey = await crypto.subtle.sign(
    'HMAC',
    derivationKey,
    toBuffer(encoder.encode('SecureMessaging-HMAC-v1'))
  );

  return crypto.subtle.importKey(
    'raw',
    derivedKey,
    {
      name: 'HMAC',
      hash: 'SHA-256',
    },
    false,
    ['sign', 'verify']
  );
}

export async function encryptMessage(
  session: AesSession,
  message: string
): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(16));

  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-CBC',
      iv,
    },
    session.key,
    toBuffer(encoder.encode(message))
  );

  const data = combine(iv, new Uint8Array(encrypted));

  const hmacKey = await createHmacKey(session);

  const hmac = await crypto.subtle.sign(
    'HMAC',
    hmacKey,
    toBuffer(data)
  );

  const result = combine(data, new Uint8Array(hmac));

  return toBase64(result);
}

export async function decryptMessage(
  session: AesSession,
  encryptedBase64: string
): Promise<string> {
  const encryptedBytes = fromBase64(encryptedBase64);

  if (
    encryptedBytes.length < 64 ||
    (encryptedBytes.length - 48) % 16 !== 0
  ) {
    throw new Error('Invalid encrypted message.');
  }

  const data = encryptedBytes.slice(0, -32);
  const receivedHmac = encryptedBytes.slice(-32);

  const hmacKey = await createHmacKey(session);

  const isValid = await crypto.subtle.verify(
    'HMAC',
    hmacKey,
    toBuffer(receivedHmac),
    toBuffer(data)
  );

  if (!isValid) {
    throw new Error('Message integrity check failed.');
  }

  const iv = data.slice(0, 16);
  const ciphertext = data.slice(16);

  const decrypted = await crypto.subtle.decrypt(
    {
      name: 'AES-CBC',
      iv,
    },
    session.key,
    toBuffer(ciphertext)
  );

  return decoder.decode(decrypted);
}
