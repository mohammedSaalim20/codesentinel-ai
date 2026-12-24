# CodeSentinel AI — Firestore Security Specification (Phase 0)

## Data Invariants
1. **Strict Ownership Isolation**: Every document in `users`, `repositories`, `scans`, `findings`, `auditDocs`, and `falsePositives` belongs to a single verified `ownerId == request.auth.uid`.
2. **PII Isolation**: User email addresses reside exclusively in `/users/{userId}`, which permits `get`, `create`, and `update` only by `isOwner(userId)` (no blanket reads, no `list`).
3. **Referential Integrity**: A `ScanRecord`, `FindingRecord`, or `FalsePositiveRule` cannot be created unless its parent `/repositories/{repoId}` document exists and belongs to `request.auth.uid`.
4. **Immutable Audit Fields**: `ownerId`, `createdAt`, `repoId`, `scanId`, and `fingerprint` cannot be altered after creation.
5. **Terminal State Locking**: Once a `ScanRecord` reaches `completed`, `failed`, or `cancelled`, standard users cannot mutate its scores or status.
6. **Temporal Integrity**: `createdAt` on create and `updatedAt` on update must strictly equal `request.time`.
7. **Zero Plaintext Secrets**: GitHub PATs are never included in the `Repository` schema; any shadow field such as `accessToken` or `isAdmin` is rejected by `hasOnly`.

## The "Dirty Dozen" Adversarial Payloads
1. **Identity Spoofing on Repo Create**: `{ "ownerId": "victim_uid", ... }` by `attacker_uid` -> `PERMISSION_DENIED`.
2. **Shadow Field Injection (Privilege Escalation)**: Creating `/users/{uid}` with `{ ..., "role": "admin", "isAdmin": true }` -> `PERMISSION_DENIED`.
3. **Unverified Email Bypass**: Reading/writing with `email: "saalim.patil@gmail.com"`, `email_verified: false` -> `PERMISSION_DENIED`.
4. **Cross-Tenant PII Read**: `GET /users/victim_uid` by `attacker_uid` -> `PERMISSION_DENIED`.
5. **Blanket Collection Scraping**: `LIST /findings` without `where('ownerId', '==', uid)` -> `PERMISSION_DENIED`.
6. **Orphaned Scan Injection**: Creating `/scans/{scanId}` referencing non-existent `repoId: "nonexistent"` -> `PERMISSION_DENIED`.
7. **Cross-Owner Parent Hijack**: Creating `/findings/{id}` with `ownerId: attacker_uid` pointing to `repoId` owned by `victim_uid` -> `PERMISSION_DENIED`.
8. **Resource Poisoning via Oversized ID**: Creating `/repositories/${"a".repeat(200)}` -> `PERMISSION_DENIED`.
9. **Value Poisoning on Status Update**: Updating `/findings/{id}` `status` to `"HackedStatus"` or a 500KB string -> `PERMISSION_DENIED`.
10. **Terminal Scan Tampering**: Updating `overallScore: 100` on a `status: "completed"` scan -> `PERMISSION_DENIED`.
11. **Backdated Timestamp Forgery**: Creating a document with client timestamp `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
12. **Secret Exfiltration Shadow Field**: Updating `/repositories/{repoId}` with `{ "accessToken": "ghp_secret" }` -> `PERMISSION_DENIED`.
