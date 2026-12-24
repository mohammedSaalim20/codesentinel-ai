import crypto from 'crypto';
import type { Request, Response, NextFunction } from 'express';

const ENCRYPTION_KEY: Buffer = (() => {
  const envKey = process.env.TOKEN_ENCRYPTION_KEY?.trim();
  if (envKey && /^[0-9a-fA-F]{64}$/.test(envKey)) {
    return Buffer.from(envKey, 'hex');
  }
  return crypto.randomBytes(32);
})();

interface EncryptedTokenRecord {
  iv: string;
  authTag: string;
  ciphertext: string;
  createdAt: number;
}

const tokenVault = new Map<string, EncryptedTokenRecord>();
const TOKEN_TTL_MS = 1000 * 60 * 60 * 6;

export function storeEncryptedToken(plaintextToken: string): string {
  const clean = plaintextToken.trim();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(clean, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const tokenRef = `tok_${crypto.randomBytes(12).toString('hex')}`;

  tokenVault.set(tokenRef, {
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
    ciphertext: encrypted.toString('hex'),
    createdAt: Date.now(),
  });
  return tokenRef;
}

export function retrieveDecryptedToken(tokenRef?: string): string | undefined {
  if (!tokenRef) return undefined;
  const record = tokenVault.get(tokenRef);
  if (!record) return undefined;
  if (Date.now() - record.createdAt > TOKEN_TTL_MS) {
    tokenVault.delete(tokenRef);
    return undefined;
  }
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    ENCRYPTION_KEY,
    Buffer.from(record.iv, 'hex'),
  );
  decipher.setAuthTag(Buffer.from(record.authTag, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(record.ciphertext, 'hex')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function deleteEncryptedToken(tokenRef?: string): void {
  if (tokenRef) tokenVault.delete(tokenRef);
}

const BLOCKED_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\.0\.0\.0$/,
  /^::1$/,
  /\.local$/i,
  /\.internal$/i,
];

export interface ParsedGithubRepo {
  owner: string;
  repo: string;
  normalizedUrl: string;
}

export function parseAndValidateGithubUrl(rawUrl: string): ParsedGithubRepo {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0 || rawUrl.length > 400) {
    throw new Error('Invalid repository URL.');
  }

  let candidate = rawUrl.trim();
  if (/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(candidate)) {
    candidate = `https://github.com/${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Malformed repository URL. Expected https://github.com/owner/repo');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS repository URLs are permitted.');
  }

  const host = parsed.hostname.toLowerCase();
  if (BLOCKED_HOST_PATTERNS.some((re) => re.test(host))) {
    throw new Error('Blocked host: internal or private network addresses are prohibited.');
  }

  if (host !== 'github.com' && host !== 'www.github.com') {
    throw new Error('Currently only github.com URLs (or the built-in benchmark fixture) are supported.');
  }

  const segments = parsed.pathname
    .replace(/\.git$/i, '')
    .split('/')
    .filter(Boolean);

  if (segments.length < 2) {
    throw new Error('Repository URL must specify both owner and repository name.');
  }

  const [owner, repo] = segments;
  const safeNameRegex = /^[a-zA-Z0-9_.-]{1,100}$/;
  if (!safeNameRegex.test(owner) || !safeNameRegex.test(repo)) {
    throw new Error('Repository owner or name contains unsupported characters.');
  }

  return {
    owner,
    repo,
    normalizedUrl: `https://github.com/${owner}/${repo}`,
  };
}

export function validateSafeFilePath(filePath: string): boolean {
  if (!filePath || filePath.length > 400) return false;
  if (filePath.includes('\0') || filePath.startsWith('/') || filePath.startsWith('\\')) return false;
  const parts = filePath.split(/[\\/]/);
  return !parts.some((p) => p === '..');
}

export function redactSecretsInText(input: string): string {
  return input
    .replace(/(AKIA[0-9A-Z]{4})[0-9A-Z]{12}/g, '$1************')
    .replace(/(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9]{20,}/g, '$1****************')
    .replace(/(sk_(?:live|test)_[A-Za-z0-9]{4})[A-Za-z0-9]{16,}/g, '$1****************')
    .replace(/(AIza[0-9A-Za-z\-_]{4})[0-9A-Za-z\-_]{25,}/g, '$1********************')
    .replace(/(xox[baprs]-[0-9A-Za-z]{4})[0-9A-Za-z-]{12,}/g, '$1************')
    .replace(/((?:password|passwd|secret|api_key|apikey|token)\s*[:=]\s*['"])([^'"]{6,})(['"])/gi, (_, p1, p2, p3) => {
      const visible = p2.slice(0, 3);
      return `${p1}${visible}${'*'.repeat(Math.min(12, Math.max(4, p2.length - 3)))}${p3}`;
    });
}

export function fenceUntrustedCode(filePath: string, code: string): string {
  const safePath = filePath.replace(/[^\w./\-@]/g, '_');
  const redacted = redactSecretsInText(code.slice(0, 8000));
  return `<UNTRUSTED_REPOSITORY_FILE path="${safePath}">\n${redacted}\n</UNTRUSTED_REPOSITORY_FILE>`;
}

const rateBuckets = new Map<string, { count: number; resetAt: number }>();

export function apiRateLimiter(maxRequests = 120, windowMs = 60_000) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const bucket = rateBuckets.get(ip);

    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(ip, { count: 1, resetAt: now + windowMs });
      return next();
    }

    if (bucket.count >= maxRequests) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait briefly before retrying.',
      });
      return;
    }

    bucket.count += 1;
    next();
  };
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
}

export function createFingerprint(parts: string[]): string {
  return crypto.createHash('sha256').update(parts.join('::')).digest('hex').slice(0, 24);
}
