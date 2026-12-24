import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { NextFunction, Request, Response } from 'express';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { findLocalUserByUid } from '../services/storeService.ts';

export type AuthProviderId = 'google' | 'microsoft' | 'apple' | 'local';

export interface AuthenticatedUser {
  uid: string;
  email: string;
  name: string;
  picture?: string;
  emailVerified: boolean;
  provider: AuthProviderId;
  username?: string;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      authUser?: AuthenticatedUser;
      sessionToken?: string;
    }
  }
}

function readFirebaseProjectId(): string {
  const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
  const raw = fs.readFileSync(configPath, 'utf8');
  const parsed = JSON.parse(raw) as { projectId?: string };
  if (!parsed.projectId) {
    throw new Error('firebase-applet-config.json is missing projectId.');
  }
  return parsed.projectId;
}

const projectId = readFirebaseProjectId();
const adminApp = getApps().length ? getApp() : initializeApp({ projectId });
const adminAuth = getAuth(adminApp);

// HMAC signing key for system-based username/password sessions.
// Reads process.env.SESSION_SECRET if provided, otherwise uses an ephemeral random 256-bit key in memory.
const SESSION_SECRET = process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const SESSION_PREFIX = 'cs_sess_';

// Revoked session token IDs (invalidated immediately on sign-out)
const revokedJtis = new Map<string, number>();

function pruneRevokedJtis(): void {
  const now = Date.now();
  for (const [jti, exp] of revokedJtis.entries()) {
    if (exp <= now) revokedJtis.delete(jti);
  }
}

function signPayload(payloadB64: string): string {
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
}

export function createSessionToken(user: {
  uid: string;
  username: string;
  name: string;
}): string {
  const now = Date.now();
  const payload = {
    uid: user.uid,
    username: user.username,
    name: user.name,
    jti: crypto.randomBytes(12).toString('hex'),
    iat: now,
    exp: now + SESSION_TTL_MS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = signPayload(payloadB64);
  return `${SESSION_PREFIX}${payloadB64}.${sig}`;
}

export function verifySessionToken(rawToken: string): AuthenticatedUser | null {
  if (!rawToken.startsWith(SESSION_PREFIX)) return null;
  const body = rawToken.slice(SESSION_PREFIX.length);
  const dotIdx = body.indexOf('.');
  if (dotIdx <= 0) return null;

  const payloadB64 = body.slice(0, dotIdx);
  const providedSig = body.slice(dotIdx + 1);
  if (!payloadB64 || !providedSig) return null;

  const expectedSig = signPayload(payloadB64);
  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (
    providedBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(providedBuf, expectedBuf)
  ) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      uid?: string;
      username?: string;
      name?: string;
      jti?: string;
      exp?: number;
    };
    if (!parsed.uid || !parsed.jti || typeof parsed.exp !== 'number') return null;
    if (Date.now() > parsed.exp) return null;
    if (revokedJtis.has(parsed.jti)) return null;

    const record = findLocalUserByUid(parsed.uid);
    if (!record) return null;

    return {
      uid: record.uid,
      email: '',
      name: record.displayName,
      emailVerified: true,
      provider: 'local',
      username: record.username,
    };
  } catch {
    return null;
  }
}

export function revokeSessionToken(rawToken: string): void {
  if (!rawToken.startsWith(SESSION_PREFIX)) return;
  const body = rawToken.slice(SESSION_PREFIX.length);
  const dotIdx = body.indexOf('.');
  if (dotIdx <= 0) return;
  try {
    const parsed = JSON.parse(Buffer.from(body.slice(0, dotIdx), 'base64url').toString('utf8')) as {
      jti?: string;
      exp?: number;
    };
    if (parsed.jti && typeof parsed.exp === 'number') {
      revokedJtis.set(parsed.jti, parsed.exp);
      pruneRevokedJtis();
    }
  } catch {
    // ignore malformed token
  }
}

function mapFirebaseProvider(signInProvider?: string): AuthProviderId {
  if (signInProvider === 'microsoft.com') return 'microsoft';
  if (signInProvider === 'apple.com') return 'apple';
  return 'google';
}

/**
 * Verifies either:
 * 1) A signed local username/password session token (cs_sess_...), OR
 * 2) A Firebase SSO ID token (Google, Microsoft, or Apple) via verifyIdToken(token).
 * verifyIdToken requires zero IAM permissions and works on Starter Tier.
 */
export async function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }

  const token = authHeader.slice(7).trim();
  if (!token || token.startsWith('cs_push_')) {
    res.status(401).json({ error: 'Valid sign-in token required.' });
    return;
  }

  // System-based local username/password session token
  if (token.startsWith(SESSION_PREFIX)) {
    const localUser = verifySessionToken(token);
    if (!localUser) {
      res.status(401).json({ error: 'Your session has expired or was signed out. Please sign in again.' });
      return;
    }
    req.authUser = localUser;
    req.sessionToken = token;
    next();
    return;
  }

  // Firebase SSO ID token (Google / Microsoft / Apple)
  try {
    const decoded = await adminAuth.verifyIdToken(token);
    const provider = mapFirebaseProvider(decoded.firebase?.sign_in_provider);
    req.authUser = {
      uid: decoded.uid,
      email: decoded.email || '',
      name:
        (typeof decoded.name === 'string' && decoded.name.trim()) ||
        decoded.email?.split('@')[0] ||
        'User',
      picture: typeof decoded.picture === 'string' ? decoded.picture : undefined,
      emailVerified: Boolean(decoded.email_verified),
      provider,
    };
    next();
  } catch {
    res.status(401).json({ error: 'Your SSO session has expired or is invalid. Please sign in again.' });
  }
}
