# Transactional verification receipts

**Status:** implemented by Prompt 04 (tracker [#35](https://github.com/derekzacharias/clanker/issues/35), P1-15). Builds on attempt-scoped receipts from Prompt 01.

## Transaction boundary

- **Manual verification (`MarkVerifiedWithReceipt`)** now opens one SQLite transaction under the store mutex and performs the item state transition (`resolved`), `verified_report_id`/notes, action-item outcome, action counts recomputation and attempt-specific receipt insert inside that same transaction. Any failure (receipt insert, action-state write, commit) rolls back all related writes and returns a safe error; the item stays `pending_verification`/`applied`, counts stay unchanged and no receipt exists.
- **Managed verification (`evaluateVerificationsTx`)** already runs inside the report reconciliation transaction (`ReconcileReport`) alongside findings/absences, action-item outcomes, counts, receipts and report state. A receipt-writing failure rolls back the whole remediation reconciliation. Report ingestion remains accepted because the report row and durable `report_derivations` outbox row are written in the receipt transaction; the derivation is marked failed/pending and visible in `/api/meta` and health, and replaying the report repairs it exactly once.
- Existing durable outbox (`report_derivations`) is used for managed report derivation; no second outbox or cross-store multi-write assumption was introduced. Manual verification is a single-store transaction with API audit after commit; failure returns a precise conflict/error and leaves no partial proof.

## Receipt identity and idempotency

- Receipt identity (`VR-...`) includes action row, attempt ID, item, verification report, outcome and source; the database unique index `(action_id, item_id, verification_report_id, source)` remains in force. Same attempt/finding/report/outcome inserts are ignored/deduplicated; separate findings, partial verification outcomes, distinct attempts and separate reports remain distinct legitimate receipts.
- Replaying a committed report/derivation does not add duplicate receipts or counter changes; replaying an already-resolved manual verification is rejected without changing state/receipts. Failure injection followed by retry produces exactly one receipt and consistent action/item counts.
- Historical records are preserved; no proof is reconstructed for legacy receipts. Cross-store reads (`report retention` protecting reports referenced by receipts, exemptions/false-positive flows) remain unchanged and are covered by existing tests.

## Tests

- `internal/vuln/remediate/receipt_transaction_test.go`: `TestReviewReceiptWrite` (trigger-injected receipt failure rolls back item/action/counts/receipts; retry succeeds once; replay produces no duplicate), `TestReceiptFailureAtActionUpdateRollsBackItem` (failure at action-state write rolls back earlier item update and receipts; retry succeeds).
- `internal/vuln/api/receipt_recovery_test.go`: `TestManagedReceiptFailureRollsBackAndOutboxRecovers` (managed receipt insert failure during report derivation rolls back reconciliation, visible failed derivation outbox, report accepted; retry repairs to one attempt-scoped receipt and verified operation; duplicate upload stays idempotent).
- Existing acceptance scenario tests (`77 verified / 2 still present / 1 inconclusive`), incomplete-scope non-resolution, report retention protection, earlier attempt history, manual/receipt API tests and the full Go suite remain green.
