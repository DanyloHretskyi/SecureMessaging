
import { keycloak } from '../keycloak';
import {
  calculateSha256,
  decryptMessage,
  encryptMessage,
  encryptSessionData,
  generateAesKey,
  type AesSession,
} from './cryptoService';

const API_URL = 'https://localhost:7130';

export interface CryptoSession {
  aesKey: AesSession;
  sessionId: string;
  userId: string;
}

export interface SessionInfo {
  sessionId: string;
  isValid: boolean;
  expiresAt: string;
}

export interface HttpLogEntry {
  id: string;
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  requestBody: unknown;
  status: number | null;
  durationMs: number;
  responseHeaders: Record<string, string>;
  responseBody: unknown;
  error?: string;
}

type LogCallback = (entry: HttpLogEntry) => void;

let currentSession: CryptoSession | null = null;

export function clearCryptoSession(): void {
  currentSession = null;
}

function hideSecrets(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(hideSecrets);
  }

  if (value && typeof value === 'object') {
    const result: Record<string, unknown> = {};

    for (const [key, item] of Object.entries(value)) {
      const normalized = key.toLowerCase();

      if (
        normalized.includes('token') ||
        normalized.includes('secret') ||
        normalized.includes('privatekey') ||
        normalized === 'key' ||
        normalized === 'iv' ||
        normalized === 'code_verifier'
      ) {
        result[key] = '[hidden]';
      } else {
        result[key] = hideSecrets(item);
      }
    }

    return result;
  }

  return value;
}

function safeHeaders(
  headers: Record<string, string>
): Record<string, string> {
  const result = { ...headers };

  if (result.Authorization) {
    result.Authorization = 'Bearer [hidden]';
  }

  return result;
}

async function apiRequest(
  path: string,
  method: string,
  onLog: LogCallback,
  headers: Record<string, string> = {},
  body?: unknown
): Promise<{ status: number; data: unknown }> {

  await keycloak.updateToken(30);

  if (!keycloak.token) {
    throw new Error('Access token is missing.');
  }

  const requestHeaders: Record<string, string> = {
    ...headers,
    Authorization: `Bearer ${keycloak.token}`,
  };

  if (body !== undefined) {
    requestHeaders['Content-Type'] = 'application/json';
  }

  const started = performance.now();
  let status: number | null = null;
  let responseBody: unknown = null;
  let responseHeaders: Record<string, string> = {};

  try {
    const response = await fetch(`${API_URL}${path}`, {
      method,
      headers: requestHeaders,
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    status = response.status;

    responseHeaders = Object.fromEntries(
      response.headers.entries()
    );

    const text = await response.text();

    if (text) {
      try {
        responseBody = JSON.parse(text);
      } catch {
        responseBody = text;
      }
    }

    onLog({
      id: crypto.randomUUID(),
      method,
      url: `${API_URL}${path}`,
      requestHeaders: safeHeaders(requestHeaders),
      requestBody: hideSecrets(body ?? null),
      status,
      durationMs: Math.round(performance.now() - started),
      responseHeaders,
      responseBody: hideSecrets(responseBody),
    });

    return { status, data: responseBody };
  } catch (error) {
    onLog({
      id: crypto.randomUUID(),
      method,
      url: `${API_URL}${path}`,
      requestHeaders: safeHeaders(requestHeaders),
      requestBody: hideSecrets(body ?? null),
      status,
      durationMs: Math.round(performance.now() - started),
      responseHeaders,
      responseBody: null,
      error: 'Network request failed',
    });

    throw error;
  }
}

export async function getSessions(
  onLog: LogCallback
): Promise<SessionInfo[]> {
  const response = await apiRequest(
    '/api/sessions',
    'GET',
    onLog
  );

  if (response.status !== 200) {
    throw new Error(`Failed to load sessions: ${response.status}`);
  }

  return response.data as SessionInfo[];
}

export async function establishSession(
  onLog: LogCallback
): Promise<CryptoSession> {
  const rsaResponse = await apiRequest(
    '/api/crypto-keys/generate/rsa-keys',
    'POST',
    onLog
  );

  if (rsaResponse.status !== 200) {
    throw new Error(`RSA generation failed: ${rsaResponse.status}`);
  }

  const rsaId = Number(rsaResponse.data);

  const publicKeyResponse = await apiRequest(
    `/api/crypto-keys/rsa-public-key/${rsaId}`,
    'GET',
    onLog
  );

  if (publicKeyResponse.status !== 200) {
    throw new Error(
      `Failed to get RSA public key: ${publicKeyResponse.status}`
    );
  }

  const publicKey = String(publicKeyResponse.data);

  const aesKey = await generateAesKey();
  const sessionId = crypto.randomUUID();

  const encryptedSessionData = await encryptSessionData(
    publicKey,
    aesKey
  );

  const result = await apiRequest(
    '/api/sessions/establish',
    'POST',
    onLog,
    {
      'x-rsa-id': String(rsaId),
      'x-session-id': sessionId,
    },
    { encryptedSessionData }
  );

  if (result.status !== 200) {
    throw new Error(
      `Session establishment failed: ${result.status}`
    );
  }

  currentSession = {
    aesKey,
    sessionId,
    userId: keycloak.subject ?? '',
  };

  return currentSession;
}

export async function sendEncryptedMessage(
  message: string,
  onLog: LogCallback
): Promise<string> {
  if (
    !currentSession ||
    currentSession.userId !== (keycloak.subject ?? '')
  ) {
    await establishSession(onLog);
  }

  for (let attempt = 0; attempt < 2; attempt++) {
    const session = currentSession!;

    const cipherText = await encryptMessage(
      session.aesKey,
      message
    );

    const messageHash = await calculateSha256(message);

    const response = await apiRequest(
      '/api/messages/send',
      'POST',
      onLog,
      {
        'x-session-id': session.sessionId,
        'x-hash': messageHash,
      },
      { cipherText }
    );

    if (response.status === 440) {
      if (attempt === 0) {
        await establishSession(onLog);
        continue;
      }

      throw new Error('The renewed session has expired.');
    }

    if (response.status !== 200) {
      throw new Error(
        `Message request failed: HTTP ${response.status}`
      );
    }

    const result = response.data as {
      cipherText: string;
    };

    if (!result?.cipherText) {
      throw new Error('Invalid encrypted server response.');
    }

    return decryptMessage(session.aesKey, result.cipherText);
  }

  throw new Error('Message could not be sent.');
}
