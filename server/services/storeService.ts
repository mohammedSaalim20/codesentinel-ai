import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import {
  DocumentAuditResult,
  FindingStatus,
  IngestTokenMeta,
  RepositoryInfo,
  ScanJobResult,
  UnifiedFinding,
} from '../../shared/types.ts';
import { BENCHMARK_FIXTURE_REPO } from './githubService.ts';
import { calculateDeterministicScores } from './scoringService.ts';

export interface FalsePositiveRecord {
  id: string;
  repoId: string;
  fingerprint: string;
  reason: string;
  createdAt: string;
  ownerUid: string;
}

export interface AuditLogEntry {
  id: string;
  action: string;
  target: string;
  timestamp: string;
  ownerUid: string;
}

interface StoredIngestToken extends IngestTokenMeta {
  tokenHash: string;
  ownerUid: string;
}

export interface LocalUserRecord {
  uid: string;
  username: string;
  usernameLower: string;
  displayName: string;
  passwordHash: string; // format: saltHex:scryptHashHex
  createdAt: string;
}

interface StoreData {
  repositories: RepositoryInfo[];
  scans: ScanJobResult[];
  auditDocs: DocumentAuditResult[];
  falsePositives: FalsePositiveRecord[];
  auditLogs: AuditLogEntry[];
  ingestTokens: StoredIngestToken[];
  localUsers: LocalUserRecord[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STORE_PATH = path.join(DATA_DIR, 'codesentinel-store.json');

function ensureStore(): StoreData {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (fs.existsSync(STORE_PATH)) {
      const raw = fs.readFileSync(STORE_PATH, 'utf8');
      const parsed = JSON.parse(raw) as Partial<StoreData>;
      const repos = Array.isArray(parsed.repositories)
        ? parsed.repositories.filter((r) => r.id !== BENCHMARK_FIXTURE_REPO.id)
        : [];
      const rawScans = Array.isArray(parsed.scans) ? parsed.scans : [];
      const hadSnippets = rawScans.some(
        (scan) => Array.isArray(scan.findings) && scan.findings.some((f) => Boolean(f.codeSnippet)),
      );
      const loaded: StoreData = {
        repositories: repos,
        scans: rawScans.map((scan) => ({
          ...scan,
          findings: Array.isArray(scan.findings)
            ? scan.findings.map((f) => ({ ...f, codeSnippet: '' }))
            : [],
        })),
        auditDocs: Array.isArray(parsed.auditDocs) ? parsed.auditDocs : [],
        falsePositives: Array.isArray(parsed.falsePositives) ? parsed.falsePositives : [],
        auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs : [],
        ingestTokens: Array.isArray(parsed.ingestTokens) ? parsed.ingestTokens : [],
        localUsers: Array.isArray(parsed.localUsers) ? parsed.localUsers : [],
      };
      if (hadSnippets) {
        try {
          const tmpPath = `${STORE_PATH}.tmp`;
          fs.writeFileSync(tmpPath, JSON.stringify(loaded, null, 2), 'utf8');
          fs.renameSync(tmpPath, STORE_PATH);
        } catch {
          // Ignore write failures on read-only filesystems
        }
      }
      return loaded;
    }
  } catch {
    // Fall back to fresh store if file is unreadable
  }

  return {
    repositories: [],
    scans: [],
    auditDocs: [],
    falsePositives: [],
    auditLogs: [],
    ingestTokens: [],
    localUsers: [],
  };
}

const state: StoreData = ensureStore();

function persist(): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    // Zero-code-retention policy: NEVER persist repository source code, code snippets, or plaintext access tokens to disk.
    const sanitized: StoreData = {
      ...state,
      repositories: state.repositories
        .filter((r) => r.id !== BENCHMARK_FIXTURE_REPO.id)
        .map(({ tokenRef: _ignored, ...rest }) => rest),
      scans: state.scans.slice(0, 200).map((scan) => ({
        ...scan,
        findings: scan.findings.map((f) => ({
          ...f,
          codeSnippet: '',
        })),
      })),
      auditDocs: state.auditDocs.slice(0, 150),
      auditLogs: state.auditLogs.slice(0, 500),
      ingestTokens: state.ingestTokens.slice(0, 200),
      localUsers: state.localUsers.slice(0, 500),
    };
    const tmpPath = `${STORE_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(sanitized, null, 2), 'utf8');
    fs.renameSync(tmpPath, STORE_PATH);
  } catch {
    // Keep operating cleanly in memory if filesystem is read-only
  }
}

export function addAuditLog(action: string, target: string, ownerUid: string): void {
  state.auditLogs.unshift({
    id: `log_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`,
    action,
    target,
    timestamp: new Date().toISOString(),
    ownerUid,
  });
  state.auditLogs = state.auditLogs.slice(0, 500);
  persist();
}

export function getAllSessionHydrationRepos(): RepositoryInfo[] {
  return state.repositories;
}

export function getPersistedRepos(ownerUid: string): RepositoryInfo[] {
  const userRepos = state.repositories.filter((r) => r.ownerUid === ownerUid);
  return [BENCHMARK_FIXTURE_REPO, ...userRepos];
}

export function getPersistedRepoById(repoId: string, ownerUid: string): RepositoryInfo | undefined {
  if (repoId === BENCHMARK_FIXTURE_REPO.id) return BENCHMARK_FIXTURE_REPO;
  return state.repositories.find((r) => r.id === repoId && r.ownerUid === ownerUid);
}

export function upsertPersistedRepo(repo: RepositoryInfo, ownerUid: string): void {
  if (repo.id === BENCHMARK_FIXTURE_REPO.id) return;
  const scopedRepo: RepositoryInfo = { ...repo, ownerUid };
  const idx = state.repositories.findIndex((r) => r.id === scopedRepo.id);
  if (idx >= 0) {
    if (state.repositories[idx].ownerUid !== ownerUid) {
      throw new Error('Forbidden: repository belongs to a different account.');
    }
    state.repositories[idx] = scopedRepo;
  } else {
    state.repositories.unshift(scopedRepo);
  }
  persist();
}

export function deletePersistedRepo(repoId: string, ownerUid: string): boolean {
  if (repoId === BENCHMARK_FIXTURE_REPO.id) return false;
  const before = state.repositories.length;
  state.repositories = state.repositories.filter(
    (r) => !(r.id === repoId && r.ownerUid === ownerUid),
  );
  if (state.repositories.length === before) return false;
  state.scans = state.scans.filter((s) => !(s.repoId === repoId && s.ownerUid === ownerUid));
  state.falsePositives = state.falsePositives.filter(
    (fp) => !(fp.repoId === repoId && fp.ownerUid === ownerUid),
  );
  persist();
  return true;
}

export function getPersistedScans(ownerUid: string): ScanJobResult[] {
  return state.scans.filter((s) => s.ownerUid === ownerUid);
}

export function getPersistedScanById(scanId: string, ownerUid: string): ScanJobResult | undefined {
  return state.scans.find((s) => s.id === scanId && s.ownerUid === ownerUid);
}

export function upsertPersistedScan(scan: ScanJobResult, ownerUid: string): void {
  const scopedScan: ScanJobResult = { ...scan, ownerUid };
  const idx = state.scans.findIndex((s) => s.id === scopedScan.id);
  if (idx >= 0) {
    if (state.scans[idx].ownerUid !== ownerUid) {
      throw new Error('Forbidden: scan record belongs to a different account.');
    }
    state.scans[idx] = scopedScan;
  } else {
    state.scans.unshift(scopedScan);
  }
  persist();
}

export function getAllPersistedFindings(ownerUid: string): UnifiedFinding[] {
  const seen = new Map<string, UnifiedFinding>();
  for (const scan of state.scans) {
    if (scan.ownerUid !== ownerUid) continue;
    for (const f of scan.findings) {
      const key = `${scan.id}:${f.id}`;
      if (!seen.has(key)) seen.set(key, f);
    }
  }
  return Array.from(seen.values());
}

export function updatePersistedFindingStatus(
  findingId: string,
  status: FindingStatus,
  ownerUid: string,
  reason?: string,
): { finding: UnifiedFinding; updatedScan: ScanJobResult } | null {
  for (const scan of state.scans) {
    if (scan.ownerUid !== ownerUid) continue;
    const idx = scan.findings.findIndex((f) => f.id === findingId);
    if (idx !== -1) {
      const updated: UnifiedFinding = { ...scan.findings[idx], status, ownerUid };
      scan.findings[idx] = updated;
      scan.scores = calculateDeterministicScores(scan.findings);

      if (status === 'False Positive') {
        const exists = state.falsePositives.some(
          (fp) =>
            fp.ownerUid === ownerUid &&
            fp.repoId === updated.repoId &&
            fp.fingerprint === updated.fingerprint,
        );
        if (!exists) {
          state.falsePositives.unshift({
            id: `fp_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`,
            repoId: updated.repoId,
            fingerprint: updated.fingerprint,
            reason: reason?.trim() || 'Marked as False Positive during triage',
            createdAt: new Date().toISOString(),
            ownerUid,
          });
        }
      } else {
        state.falsePositives = state.falsePositives.filter(
          (fp) =>
            !(
              fp.ownerUid === ownerUid &&
              fp.repoId === updated.repoId &&
              fp.fingerprint === updated.fingerprint
            ),
        );
      }

      persist();
      addAuditLog('finding.status_updated', `${updated.id} -> ${status}`, ownerUid);
      return { finding: updated, updatedScan: scan };
    }
  }
  return null;
}

export function getFalsePositiveFingerprints(repoId: string, ownerUid: string): string[] {
  return state.falsePositives
    .filter((fp) => fp.ownerUid === ownerUid && fp.repoId === repoId)
    .map((fp) => fp.fingerprint);
}

export function getFalsePositives(ownerUid: string): FalsePositiveRecord[] {
  return state.falsePositives.filter((fp) => fp.ownerUid === ownerUid);
}

export function getAuditDocuments(ownerUid: string): DocumentAuditResult[] {
  return state.auditDocs.filter((d) => d.ownerUid === ownerUid);
}

export function saveAuditDocument(doc: DocumentAuditResult, ownerUid: string): void {
  state.auditDocs.unshift({ ...doc, ownerUid });
  state.auditDocs = state.auditDocs.slice(0, 150);
  persist();
}

export function deleteAuditDocument(docId: string, ownerUid: string): boolean {
  const before = state.auditDocs.length;
  state.auditDocs = state.auditDocs.filter((d) => !(d.id === docId && d.ownerUid === ownerUid));
  if (state.auditDocs.length < before) {
    persist();
    return true;
  }
  return false;
}

export function getAuditLogs(ownerUid: string): AuditLogEntry[] {
  return state.auditLogs.filter((l) => l.ownerUid === ownerUid);
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function listIngestTokens(ownerUid: string): IngestTokenMeta[] {
  return state.ingestTokens
    .filter((t) => t.ownerUid === ownerUid)
    .map(({ tokenHash: _h, ...meta }) => meta);
}

export function createIngestToken(
  label: string,
  ownerUid: string,
  repoScope?: string,
): { token: string; meta: IngestTokenMeta } {
  const rawSecret = `cs_push_${crypto.randomBytes(24).toString('hex')}`;
  const meta: IngestTokenMeta = {
    id: `tok_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
    label: label.trim().slice(0, 80) || 'CI/CD Runner Token',
    prefix: `${rawSecret.slice(0, 14)}...`,
    repoScope: repoScope?.trim().slice(0, 120) || '*',
    createdAt: new Date().toISOString(),
    ownerUid,
  };

  state.ingestTokens.unshift({
    ...meta,
    ownerUid,
    tokenHash: hashToken(rawSecret),
  });
  state.ingestTokens = state.ingestTokens.slice(0, 200);
  persist();
  addAuditLog('ingest_token.created', `${meta.label} (scope=${meta.repoScope})`, ownerUid);
  return { token: rawSecret, meta };
}

export function revokeIngestToken(tokenId: string, ownerUid: string): boolean {
  const before = state.ingestTokens.length;
  state.ingestTokens = state.ingestTokens.filter(
    (t) => !(t.id === tokenId && t.ownerUid === ownerUid),
  );
  if (state.ingestTokens.length < before) {
    persist();
    addAuditLog('ingest_token.revoked', tokenId, ownerUid);
    return true;
  }
  return false;
}

export function verifyIngestToken(
  rawToken: string,
  repoFullName?: string,
): (IngestTokenMeta & { ownerUid: string }) | null {
  if (!rawToken || !rawToken.startsWith('cs_push_')) return null;
  const candidateBuf = Buffer.from(hashToken(rawToken), 'hex');

  for (const stored of state.ingestTokens) {
    if (!stored.ownerUid) continue;
    const storedBuf = Buffer.from(stored.tokenHash, 'hex');
    if (
      storedBuf.length === candidateBuf.length &&
      crypto.timingSafeEqual(storedBuf, candidateBuf)
    ) {
      if (
        stored.repoScope &&
        stored.repoScope !== '*' &&
        repoFullName &&
        stored.repoScope.toLowerCase() !== repoFullName.trim().toLowerCase()
      ) {
        return null;
      }
      stored.lastUsedAt = new Date().toISOString();
      persist();
      const { tokenHash: _h, ...meta } = stored;
      return { ...meta, ownerUid: stored.ownerUid };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// SYSTEM-BASED LOCAL ACCOUNTS (username + scrypt salted password hash)
// ---------------------------------------------------------------------------
const USERNAME_PATTERN = /^[a-zA-Z0-9._-]{3,32}$/;

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPasswordHash(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derivedBuf.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, keyBuf);
}

export function findLocalUserByUsername(username: string): LocalUserRecord | undefined {
  const lower = username.trim().toLowerCase();
  return state.localUsers.find((u) => u.usernameLower === lower);
}

export function findLocalUserByUid(uid: string): LocalUserRecord | undefined {
  return state.localUsers.find((u) => u.uid === uid);
}

export function createLocalUser(params: {
  username: string;
  password: string;
  displayName?: string;
}): LocalUserRecord {
  const username = params.username.trim();
  if (!USERNAME_PATTERN.test(username)) {
    throw new Error(
      'Username must be 3–32 characters using only letters, numbers, dots, underscores, or hyphens.',
    );
  }
  if (
    typeof params.password !== 'string' ||
    params.password.length < 8 ||
    params.password.length > 128
  ) {
    throw new Error('Password must be between 8 and 128 characters.');
  }
  const usernameLower = username.toLowerCase();
  if (state.localUsers.some((u) => u.usernameLower === usernameLower)) {
    throw new Error('That username is already taken. Please choose another username.');
  }

  const record: LocalUserRecord = {
    uid: `local_${crypto.randomBytes(12).toString('hex')}`,
    username,
    usernameLower,
    displayName: (params.displayName?.trim() || username).slice(0, 80),
    passwordHash: hashPassword(params.password),
    createdAt: new Date().toISOString(),
  };

  state.localUsers.push(record);
  persist();
  addAuditLog('auth.local_registered', username, record.uid);
  return record;
}

export function verifyLocalUserCredentials(
  username: string,
  password: string,
): LocalUserRecord | null {
  if (typeof username !== 'string' || typeof password !== 'string') return null;
  const user = findLocalUserByUsername(username);
  if (!user) {
    // Burn comparable scrypt work to reduce timing-based username enumeration
    crypto.scryptSync(password, 'codesentinel_dummy_salt_0000', 64);
    return null;
  }
  if (!verifyPasswordHash(password, user.passwordHash)) {
    return null;
  }
  return user;
}

