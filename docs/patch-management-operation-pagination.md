# Patch management operation and campaign pagination

This document records the Prompt 09 work package (issue #36, P1-16): make
managed patch operation and deployment campaign lists complete, filterable,
accurately counted, and exportable without silent truncation.

## Problem

`GET /api/patch/operations` requested at most 200 rows and returned
`len(items)` as `total`. `GET /api/patch/campaigns` was capped at 100 rows.
Both handlers therefore reported a truncated page as the whole result.
The Verification UI also derived its active count from the fetched page,
which omitted terminal failures inconsistently and gave no way to drill
into another page or status subset.

## API behavior

### `GET /api/patch/operations`

Returns a stable keyset page of operations plus complete aggregate data for
the same filters.

Query parameters:

| Parameter | Meaning |
| --- | --- |
| `campaign_id` | Exact campaign ID. |
| `asset` | Asset host name, case-insensitive exact match. |
| `agent_id` (alias `endpoint`) | Enrolled endpoint/agent ID, case-insensitive exact match. |
| `status` | Comma-separated operation states, or `active` for explicit nonterminal states. |
| `q` | Whitespace-separated tokens; every token must match at least one of asset, action label/id, operation ID, KB, package name or target version (case-insensitive substring). |
| `cursor` | Opaque cursor returned by the previous page. |
| `limit` | Page size, 1–500, default 200 (preserves the old default page bound). |

Response fields:

- `items`: ordered by immutable `(created_at DESC, id DESC)`.
- `total`: all matching operations for the filters, independent of cursor
  and limit.
- `state_counts`: count per state for the full filtered set.
- `active`: sum of matching operations in explicit nonterminal states.
- `endpoints`: distinct logical endpoints in the full filtered set, using
  `agent_id` when present and otherwise `asset:` fallback. This is not an
  operation or attempt count.
- `next_cursor`: present only when more rows exist; absent on the last page.
- `limit`: effective page size.

The cursor is base64url of `created_at|id` in UTC RFC 3339 form. Because
both keys are immutable, updates to mutable fields (state, result, note)
cannot move a row across an already-issued cursor boundary or create
duplicates while traversing. Concurrent changes can change whether a row
matches a state filter on a later page, as with any keyset pagination, but
cannot duplicate rows; newly inserted operations newer than the cursor are
reported in the aggregate totals for that page and will be reachable on a
fresh first-page query. Invalid `limit` or `cursor` values return HTTP 400
with `invalid_limit` or `invalid_cursor`.

Active states are explicitly enumerated in
`internal/vuln/patchops/pagination.go`: `awaiting_approval`, `approved`,
`queued`, `running`, `applied`, `reboot_required`,
`verification_pending`, `partially_verified`, `inconclusive` and
`needs_reconciliation`. Terminal `verified`, `still_present`,
`rolled_back`, `canceled`, `missed_window` and `failed` states are
excluded. Unknown or future states are listed in `state_counts` but are
not guessed into `active`.

### `GET /api/patch/campaigns`

Uses the same keyset model, ordered by `(created_at DESC, id DESC)`.
Filters are `state` and `q` (name, ID, creator or note). Page size is 1–200
with default 100, preserving the previous list bound. The response returns
`items` (with server-computed canary endpoint/action summaries),
`total`, `state_counts`, `next_cursor` and `limit`.

### `GET /api/patch/operations/export`

Accepts the same filters as the operations list, ignoring `cursor` and
`limit`, and returns the complete filtered result across all pages.
`format=csv` is the default; CSV includes a stable header covering IDs,
attempt identity, asset/endpoint, action, package/target, state, change
outcome, approval/window fields, campaign/task links and timestamps.
`format=json` returns `{items, total}` using the same operation objects as
the list API. Other formats return HTTP 400. Exports above 100,000 matching
rows fail with an explicit `export_too_large` error rather than silently
truncating; this bound is documented and tested by code path inspection,
not by a 100k-row test. Both endpoints require read permission; viewer,
operator and admin roles may read, and unauthenticated requests are
rejected.

The repository's current authentication model has global roles (viewer,
operator, admin) without per-endpoint row scopes. The same filter/where
clause is shared by list rows, aggregate counts and export, so any future
row-level scope predicate must be added once in that shared filter path.
Role permissions protect list, count and export equally.

## Indexes and performance

Additive `CREATE INDEX IF NOT EXISTS` migrations were added to
`internal/vuln/patchops/store.go`:

- `idx_patch_ops_page (created_at DESC, id DESC)`
- `idx_patch_ops_campaign_page (campaign_id, created_at DESC, id DESC)`
- `idx_patch_ops_asset_page (asset COLLATE NOCASE, created_at DESC, id DESC)`
- `idx_patch_ops_agent_page (agent_id COLLATE NOCASE, created_at DESC, id DESC)`
- `idx_patch_ops_state_page (state, created_at DESC, id DESC)`
- `idx_patch_campaigns_page (created_at DESC, id DESC)`
- `idx_patch_campaigns_state_page (state, created_at DESC, id DESC)`

Asset and endpoint filters use `COLLATE NOCASE` equality to match the
indexes instead of wrapping columns in `lower()`. Free-text `q` search is
a bounded substring scan over matching rows, appropriate for the small
per-deployment operation sets; it is not a full-text index.

In the local test run (Go 1.27.5, temp SQLite file), seeding 300 operations
plus canceling four and traversing six pages, filtering counts and
exporting completed in about 0.6 seconds including server setup. The
125-campaign store test traversed three pages and filtered in about 0.15
seconds. `TestPatchOperationsPaginationFiltersAndExport` also asserts the
keyset tie-breaker with a batch of equal timestamps and confirms each page
reports identical full totals/counts.

## UI behavior

`ManagedDeployments` now:

- stores operation filters (`patch_status`, `patch_q`, `patch_asset`,
  `patch_campaign`, `patch_cursor`, `patch_selected`) and campaign filters
  (`campaign_state`, `campaign_q`, `campaign_cursor`) in the URL so a
  browser refresh restores the query, page and selected operations;
- shows `Active N`, endpoint count and total from the server, plus a
  clickable `Active` chip and clickable per-state count chips that drill
  into the matching filter;
- shows next/previous page controls driven by server cursors instead of
  silently dropping rows;
- exposes search, endpoint/asset, campaign and campaign-state filters;
- exports the complete filtered operation set as CSV; and
- displays `unknown` when the server omits a count rather than presenting
  a guessed partial number. On API errors the existing error state and
  refresh action remain visible.

Existing JSON fields `items` and `total` remain present, so older callers
continue to parse the responses; all new fields are additive.

## Tests

- `internal/vuln/api/patchops_pagination_test.go`
  - `TestPatchOperationsPaginationFiltersAndExport` seeds 300 operations
    across two endpoints with equal timestamps, terminal cancellations,
    default page cap, full cursor traversal, status/asset/agent/query/active
    filters, invalid pagination inputs, CSV/JSON export completeness and
    unauthenticated rejection.
  - `TestPatchCampaignsPaginationAndFiltering` creates three campaigns and
    verifies cursor traversal, state filtering, query filtering and bounds.
- `internal/vuln/patchops/pagination_test.go`
  - `TestCampaignListPageOverOneHundredWithCursorAndCounts` seeds 125
    campaigns with tied timestamps and verifies three pages, counts,
    query/state filters and invalid cursor rejection.
- `web/src/test/fix-verify.test.tsx` adds a managed-operations test that
  checks active count excludes the terminal failed operation, status-count
  drilldown issues the filtered request, refresh keeps query and selection,
  and selection survives the URL round trip.

Migration compatibility: index creation is additive and idempotent; no
column or response field was removed. No production or live system was
touched. Real endpoint patch execution remains out of scope for this work
package.
