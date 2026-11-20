# Privacy retention schedule

The code registry in `src/privacy/retention-policy.ts` supplies operational defaults for every `legal_schedule` identifier in the data inventory. These are not universal legal conclusions. Jurisdiction counsel and the accountable organization must approve any production override.

## Rules

1. Start the clock from the documented terminal event: account closure, grant expiry, case closure, facility closure, provider termination, or signal observation.
2. A legal hold must name the dataset, record selectors, authority, reason, owner, start date, and review date. Dataset-wide or indefinite silent holds are prohibited.
3. At expiry, remove primary data, derived features, search indexes, caches, federation copies, queued messages, and provider copies. Destroy the object DEK first when the schedule specifies crypto-shredding.
4. Backups age out under the backup schedule; deleted data must not be restored into active service. A restore requires replaying the deletion ledger before serving traffic.
5. Preserve only content-minimized proof of deletion where required. A deletion receipt must not recreate the deleted identity or evidence.
6. An extension or shortened schedule requires two independent approvals, jurisdiction, rationale, effective date, affected datasets, and audit receipt.

## Production reconciliation

For every deletion batch, reconcile inventory count, selected count, deleted/crypto-shredded count, held count, failures, derived-store purge, provider acknowledgement, and backup expiry horizon. Any mismatch blocks the `retention_and_deletion_test` launch evidence.
