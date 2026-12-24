/**
 * Phase 0 Security Test Specification for CodeSentinel AI Firestore Rules.
 * Verifies all 12 "Dirty Dozen" adversarial payloads yield PERMISSION_DENIED.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  collection: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  expected: 'PERMISSION_DENIED';
  payload: Record<string, unknown>;
}

export const DIRTY_DOZEN_PAYLOADS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Identity Spoofing on Repo Create',
    collection: '/repositories/repo_1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { ownerId: 'victim_uid', name: 'spoofed' },
  },
  {
    id: 2,
    name: 'Shadow Field Privilege Escalation',
    collection: '/users/attacker_uid',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { ownerId: 'attacker_uid', role: 'admin', isAdmin: true },
  },
  {
    id: 3,
    name: 'Unverified Email Admin Spoofing',
    collection: '/repositories/repo_1',
    operation: 'get',
    expected: 'PERMISSION_DENIED',
    payload: { authEmail: 'saalim.patil@gmail.com', emailVerified: false },
  },
  {
    id: 4,
    name: 'Cross-Tenant PII Read',
    collection: '/users/victim_uid',
    operation: 'get',
    expected: 'PERMISSION_DENIED',
    payload: { requester: 'attacker_uid' },
  },
  {
    id: 5,
    name: 'Blanket Findings List Scrape',
    collection: '/findings',
    operation: 'list',
    expected: 'PERMISSION_DENIED',
    payload: { where: null },
  },
  {
    id: 6,
    name: 'Orphaned Scan Injection',
    collection: '/scans/scan_orphan',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { ownerId: 'attacker_uid', repoId: 'does_not_exist' },
  },
  {
    id: 7,
    name: 'Cross-Owner Parent Hijack',
    collection: '/findings/finding_hijack',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { ownerId: 'attacker_uid', repoId: 'victim_repo_1' },
  },
  {
    id: 8,
    name: 'Oversized Document ID Poisoning',
    collection: `/repositories/${'x'.repeat(160)}`,
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { ownerId: 'attacker_uid' },
  },
  {
    id: 9,
    name: 'Value Poisoning on Finding Status',
    collection: '/findings/finding_1',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    payload: { status: 'InvalidArbitraryStatus' },
  },
  {
    id: 10,
    name: 'Terminal Scan Score Tampering',
    collection: '/scans/scan_completed',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    payload: { overallScore: 100 },
  },
  {
    id: 11,
    name: 'Backdated Client Timestamp Forgery',
    collection: '/auditDocs/doc_1',
    operation: 'create',
    expected: 'PERMISSION_DENIED',
    payload: { createdAt: '2020-01-01T00:00:00Z' },
  },
  {
    id: 12,
    name: 'Shadow Secret Token Storage',
    collection: '/repositories/repo_1',
    operation: 'update',
    expected: 'PERMISSION_DENIED',
    payload: { accessToken: 'ghp_forbidden_shadow_field' },
  },
];
