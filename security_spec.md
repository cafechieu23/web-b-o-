# Security Specification — FPT Telecom Vũng Tàu Monthly Snapshot Archive

## 1. Data Invariants

1. **Owner-Scoped Isolation**: Every `MonthlySnapshot` and `SnapshotChunk` belongs to a single verified Firebase Auth user (`ownerId == request.auth.uid`). Non-owners cannot read, list, modify, or delete another user's snapshots.
2. **PII Isolation**: `/users/{userId}` stores the user's `email` and `displayName`. Only the owning verified user may `get`, `create`, or `update` their own profile; `list` is explicitly denied.
3. **Master Gate Relational Integrity**: A `SnapshotChunk` under `/monthlySnapshots/{snapshotId}/chunks/{chunkId}` cannot exist without a valid parent `MonthlySnapshot` owned by `request.auth.uid` (verified via `existsAfter`/`getAfter` on create and `get` on read/update/delete).
4. **Terminal State Locking**: Once a `MonthlySnapshot` reaches `status == 'locked'` (Chốt sổ tháng), regular updates and chunk modifications are denied to protect historical monthly numbers from accidental overwrites. Only the bootstrapped admin (`lecuong004@gmail.com` with `email_verified == true`) can unlock or adjust status/note.
5. **Immutability & Temporal Integrity**: `ownerId`, `reportKey`, `monthKey`, and `createdAt` are immutable after creation. All `createdAt` and `updatedAt` timestamps must strictly equal `request.time`.
6. **Strict Schema & Volumetric Bounds**: All document keys are allowlisted (`hasAll` + `hasOnly`), every string has explicit `.size()` bounds, all IDs match `^[a-zA-Z0-9_\-]+$`, `monthKey` matches `^[0-9]{4}-(0[1-9]|1[0-2])$`, `groupSummaries.size() <= 25`, and `chunk.rows.size() <= 60`.

## 2. The "Dirty Dozen" Attack Payloads (All Must Return PERMISSION_DENIED)

1. **Unverified Email Write**: Authenticated user with `email_verified: false` tries to create a `MonthlySnapshot`.
2. **Identity Spoofing**: User A tries to create `/monthlySnapshots/spoof_debt_2026-12` with `ownerId: "user-B"`.
3. **Ghost / Shadow Field Injection**: User A creates or updates a `MonthlySnapshot` adding `{ "isAdmin": true }` or `{ "extraField": "x" }`.
4. **Cross-User List Scraping**: User B runs `list` on `/monthlySnapshots` without `where('ownerId', '==', 'user-B')`.
5. **PII Cross-Read**: User B attempts `get` on `/users/user-A` or `list` on `/users`.
6. **ID Poisoning**: User A attempts to create a snapshot with ID containing spaces/dots or >128 chars.
7. **Terminal State Overwrite**: User A attempts to overwrite `summary` or `rowCount` on a snapshot whose `status` is `'locked'`.
8. **Locked Snapshot Chunk Tampering**: User A attempts to create or update a chunk under a `'locked'` snapshot.
9. **Orphaned Chunk Write**: User A attempts to create `/monthlySnapshots/nonexistent_id/chunks/c0` without creating the parent snapshot in the same batch.
10. **Immutable Field Mutation**: User A attempts to change `monthKey`, `reportKey`, `ownerId`, or `createdAt` during an update.
11. **Client Timestamp Forgery**: User A creates a snapshot with a backdated `createdAt` not equal to `request.time`.
12. **Value / Array Poisoning**: User A writes `groupSummaries` with 50 items (>25) or `note` with 500 characters (>240) or invalid `reportKey: "payroll"`.
