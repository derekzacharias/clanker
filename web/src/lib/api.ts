/**
 * Typed client for the Clanker Guard HTTP API.
 *
 * The backend is authoritative for scan results, applicability, confidence and
 * risk. Nothing here recomputes any of that.
 */

import { removeStorage } from "./storage";

export type Severity = "critical" | "high" | "medium" | "low" | "unknown" | "none";
export type Applicability =
  | "confirmed_applicability"
  | "validated_behavior"
  | "probable"
  | "potential"
  | "needs_investigation"
  | "not_affected";

export interface Meta {
  tool: string;
  version: string;
  cache: string;
  web_dir: string;
  capabilities: {
    local_scan: boolean;
    network_scan: boolean;
    sbom_scan: boolean;
    llm: boolean;
    agent_push: boolean;
  };
  release: { published: boolean; base_url: string };
  derivations?: { pending: number; failed: number; last_error?: string };
  read_model?: { ready: boolean; pending: number; last_error?: string };
}

export interface Overview {
  has_data: boolean;
  metrics: {
    assets: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    kev: number;
    actionable: number;
    needs_investigation: number;
    total: number;
    /** Application-vulnerability split, separate from OS findings. */
    app_findings: number;
    app_actionable: number;
    app_kev: number;
    os_findings: number;
    os_actionable: number;
  };
  severity: CountRow[];
  priority: Vulnerability[];
  coverage: {
    assessed: number;
    incomplete?: number;
    stale: number;
    failed_recent: number;
    stale_after_days: number;
    last_scan_at?: string;
  };
  /** Aggregated application-assessment coverage (absent when no host carries it). */
  apps?: {
    apps_discovered: number;
    apps_evaluated: number;
    apps_unmapped: number;
    apps_with_findings: number;
    nvd_missing: number;
  };
  activity: ActivityRow[];
  feeds: FeedStatus[];
  limitations: string[];
  errors: string[];
  improvements_available: number;
  reviewed_findings: number;
}

export interface CountRow {
  key: string;
  count: number;
}

export interface ActivityRow {
  id: string;
  kind: string;
  host?: string;
  status: string;
  stage?: string;
  percent: number;
  finished_at?: string;
  findings?: number;
  actionable?: number;
  kev?: number;
  error?: string;
}

export interface FeedStatus {
  source: string;
  last_sync?: string;
  records: number;
  stale: boolean;
}

export interface Evidence {
  kind: string;
  detail: string;
  url?: string;
  source?: string;
}

export interface RiskFactor {
  name: string;
  weight: number;
  detail?: string;
}

export interface Link {
  label: string;
  url: string;
}

export interface Vulnerability {
  id: string;
  finding_id: string;
  report_id: string;
  cve: string;
  aliases?: string[];
  asset: string;
  product: string;
  installed_version: string;
  ecosystem: string;
  severity: Severity;
  affected: Applicability;
  confidence: "high" | "medium" | "low";
  validation_status: string;
  /** Work item derived from this finding, when one exists. Present on the detail only. */
  /** Issues tracked for this finding (normally zero or one). */
  gitlab_tickets?: GitLabTicket[];
  remediation_item?: {
    id: string;
    asset: string;
    team?: string;
    owner?: string;
    state: RemediationState;
    priority: string;
    severity: string;
    category?: string;
    due_at?: string;
    overdue: boolean;
  } | null;
  kev: boolean;
  kev_date_added?: string;
  kev_ransomware?: string;
  epss: number | null;
  epss_percentile: number | null;
  cvss: number | null;
  cvss_vector?: string;
  fixed_version?: string;
  remediation: string;
  source: string;
  advisory_id: string;
  vendor?: string;
  risk_score: number;
  first_seen: string;
  last_seen: string;
  explanation?: string;
  evidence?: Evidence[];
  confidence_increase?: string[];
  confidence_reduction?: string[];
  risk_factors?: RiskFactor[];
  references?: Link[];
  /** Inventory identity (name@version) the finding was correlated from. */
  package_ref?: string;
  analyst?: AnalystState;
  effective_affected?: Applicability;
}

export type Verdict =
  | "confirmed"
  | "false_positive"
  | "needs_investigation"
  | "remediated"
  | "request_verification";

export type ReasonCode =
  | "vendor_patch_installed"
  | "incorrect_identification"
  | "feature_not_enabled"
  | "advisory_not_applicable"
  | "other";

export interface Verification {
  supported: boolean;
  confidence: "high" | "medium" | "low";
  explanation: string;
  evidence: Evidence[];
  original_applicability: string;
  reassessed_applicability?: string;
  changed: boolean;
  category?: string;
}

export interface AnalystState {
  verdict: Verdict;
  applicability: Applicability;
  confidence: string;
  explanation: string;
  evidence?: Evidence[];
  verified_at: string;
}

export interface Feedback {
  id: string;
  finding: {
    id: string;
    cve: string;
    product: string;
    version: string;
    ecosystem: string;
    applicability: string;
  };
  verdict: Verdict;
  reason_code?: ReasonCode;
  reason_text?: string;
  analyst: string;
  created_at: string;
  verification?: Verification;
}

export interface FeedbackResponse {
  feedback: Feedback;
  verification: Verification;
  state: {
    finding_id: string;
    verdict: Verdict;
    applicability: string;
    confidence: string;
    explanation: string;
    verified_at: string;
  } | null;
  improvement_ids: string[];
  note: string;
}

export type ImprovementStatus =
  | "discovered"
  | "researching"
  | "proposed"
  | "testing"
  | "awaiting_approval"
  | "approved"
  | "deployed"
  | "monitoring"
  | "rolled_back"
  | "rejected";

export interface Metrics {
  available: boolean;
  cases: number;
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  precision: number;
  recall: number;
  accuracy: number;
}

export interface CaseResult {
  fixture: string;
  label: string;
  expected: string;
  baseline: string;
  candidate: string;
  pass: boolean;
  note?: string;
}

export interface Evaluation {
  passed: boolean;
  baseline: Metrics;
  candidate: Metrics;
  cases: CaseResult[];
  regressions?: string[];
  fixed_cases?: string[];
  notes?: string[];
  evaluated_at: string;
}

export interface Improvement {
  id: string;
  category: string;
  status: ImprovementStatus;
  title: string;
  problem: string;
  proposed_change: string;
  expected_benefit: string;
  risk_level: "low" | "medium" | "high";
  signature: string;
  affected_findings: string[];
  evidence: Evidence[];
  policy?: Record<string, unknown>;
  policy_notes?: string[];
  evaluation?: Evaluation;
  created_at: string;
  updated_at: string;
  approved_by?: string;
  approved_at?: string;
  deployed_at?: string;
  rolled_back_at?: string;
  rule_id?: string;
  rejected_reason?: string;
}

export interface ImprovementEvent {
  id: number;
  improvement_id: string;
  from: string;
  to: string;
  actor: string;
  note?: string;
  created_at: string;
}

export interface QualityMetrics {
  reviewed: number;
  confirmed: number;
  false_positives: number;
  needs_investigation: number;
  remediated: number;
  verification_supported: number;
  verification_contradicted: number;
  verification_inconclusive: number;
  false_positive_rate: number | null;
  reviewed_rate: number | null;
  findings_considered: number;
  actionable: number;
  needs_investigation_findings: number;
  open_improvements: number;
  deployed_improvements: number;
  rejected_improvements: number;
  notes?: string[];
}

export interface QualityResponse {
  metrics: QualityMetrics;
  improvement_counts: Record<string, number>;
  recent_feedback?: {
    finding_id: string;
    cve: string;
    product: string;
    verdict: Verdict;
    reason?: ReasonCode;
    analyst: string;
    created_at: string;
    supported?: boolean;
    explanation?: string;
  }[];
}

export interface VulnList {
  total: number;
  items: Vulnerability[];
  facets: {
    severity: CountRow[];
    applicability: CountRow[];
    assets: CountRow[];
    /** os | application | service */
    category: CountRow[];
    kev: number;
    fix_available: number;
  };
  applied: Record<string, unknown>;
}

export interface Asset {
  host: string;
  os: string;
  os_version: string;
  arch?: string;
  packages: number;
  findings: number;
  actionable: number;
  critical: number;
  high: number;
  kev: number;
  last_scan: string;
  stale: boolean;
  /** Build that produced the last stored report. */
  scan_tool?: string;
  /** What the enrolled agent reports about itself right now. */
  agent_version?: string;
  /** True when the last report came from a different build than the agent runs. */
  agent_outdated?: boolean;
  /** Present when the asset is an enrolled endpoint that can be rescanned from here. */
  agent_id?: string;
  /** Why a stale asset cannot simply be rescanned. */
  stale_reason?: string;
  mode?: string;
  report_id?: string;
  is_container?: boolean;
}

export interface PackageRow {
  name: string;
  version: string;
  ecosystem: string;
  source: string;
  arch?: string;
  purl?: string;
  patch_status?: string;
  /** Desktop-application inventory fields (Windows registry / MSI / winget). */
  publisher?: string;
  install_date?: string;
  scope?: string;
  product_id?: string;
  pkg_manager_id?: string;
  location?: string;
  evidence_sources?: string[];
  needs_privileges?: boolean;
}

export interface AssetDetail {
  host: string;
  asset: {
    hostname: string;
    os: string;
    os_version: string;
    os_codename?: string;
    kernel?: string;
    arch?: string;
    distro_id?: string;
    is_container?: boolean;
  };
  report_id: string;
  last_scan: string;
  mode: string;
  offline: boolean;
  /** Present when an enrolled agent can be asked to scan this asset. */
  agent_id?: string;
  agent: { version: string; last_scan: string };
  packages: PackageRow[];
  package_count: number;
  packages_truncated: boolean;
  findings: Vulnerability[];
  coverage: Coverage;
  skipped: { check: string; reason: string }[];
  /** Findings not listed because the OS package manager owns the package. */
  suppressed?: string[];
  /** Why this asset's numbers are thin (e.g. Windows coverage limits). */
  coverage_notices?: string[];
  errors: string[];
  policy: { fail_on?: string; fail_on_kev: boolean };
  history: RunSummary[];
}

export type TrendRange = "7d" | "30d" | "90d" | "180d" | "1y" | "all";

export interface AssetTrendPoint {
  scan_id: string;
  report_id: string;
  completed_at: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  unknown: number;
  kev_count: number;
  newly_detected: number | null;
  remediated: number | null;
  reopened: number | null;
  net_change: number | null;
  scan_status: string;
  assessment_complete: boolean;
  tool_version?: string;
  advisory_version?: string;
  advisory_changed: boolean;
  detection_changed: boolean;
  source: string;
  incomplete_reasons?: string[];
}

export interface AssetTrendSummary {
  current_total: number;
  period_start_total: number;
  net_change: number;
  percent_change: number | null;
  newly_detected: number | null;
  remediated: number | null;
  reopened: number | null;
  trend: "improving" | "worsening" | "unchanged" | string;
  advisory_changed: boolean;
  detection_changed: boolean;
  start_scan_id?: string;
  current_scan_id?: string;
}

export interface AssetTrendsResponse {
  asset: string;
  range: TrendRange | string;
  from?: string;
  to?: string;
  points: AssetTrendPoint[];
  summary: AssetTrendSummary | null;
  available: {
    total_snapshots: number;
    first_scan_at?: string;
    last_scan_at?: string;
  };
}

export interface Coverage {
  packages_inspected: number;
  packages_matched: number;
  advisories_checked: number;
  sources_used: string[];
  not_covered?: string[];
  limitations?: string[];
  // Positive coverage statements ("no missing security updates"), never warnings.
  notes?: string[];
  /** Application-assessment coverage; absent when the app engine did not run. */
  apps?: {
    discovered: number;
    normalized: number;
    mapped: number;
    evaluated: number;
    skipped: number;
    unrecognized?: string[];
    candidate_cves: number;
    confirmed_matches: number;
    potential_matches: number;
    excluded_cves: number;
    errors: number;
    intel_freshness?: string;
    duration_millis: number;
  };
}

export interface RunSummary {
  complete?: boolean;
  incomplete_reasons?: string[];
  id: string;
  host: string;
  started_at: string;
  finished_at: string;
  findings: number;
  actionable: number;
  kev_count: number;
  report_id: string;
}

export interface Job {
  id: string;
  kind: string;
  status: "queued" | "running" | "completed" | "failed" | "canceled";
  host?: string;
  started_at: string;
  finished_at?: string;
  stage?: string;
  stage_detail?: string;
  percent: number;
  error?: string;
  report_id?: string;
}

export interface ScanDetail {
  job: Job | null;
  report_available: boolean;
  report_id?: string;
  report?: ReportDoc;
}

export interface WindowsCVEExclusion {
  cve: string;
  status: string;
  reason: string;
  fixed_build?: string;
  kb?: string;
  document?: string;
  method?: string;
}

export interface WindowsDiagnostics {
  assessed_at: string;
  product?: string;
  edition?: string;
  display_version?: string;
  architecture?: string;
  installation_type?: string;
  servicing_channel?: string;
  support_status?: string;
  support_notes?: string[];
  major?: number;
  minor?: number;
  build_number?: string;
  ubr?: number;
  full_build?: string;
  build_valid: boolean;
  installed_update_count: number;
  installed_update_sources?: Record<string, number>;
  missing_update_count: number;
  hidden_update_count?: number;
  pending_reboot?: boolean;
  pending_reboot_reasons?: string[];
  partial_install_detected?: boolean;
  binary_version_mismatches?: string[];
  offline_catalog_used?: boolean;
  wua_status?: string;
  collector_status?: Record<string, string>;
  advisory_synced_at?: string;
  advisory_freshness?: string;
  advisory_documents: number;
  advisory_oldest?: string;
  advisory_newest?: string;
  fixed_build_fixes: number;
  cves_evaluated: number;
  cves_excluded: number;
  confirmed_vulnerable: number;
  wua_findings: number;
  build_findings: number;
  duplicate_evidence: number;
  uncertain_assessments: number;
  excluded?: WindowsCVEExclusion[];
  reopened: number;
  remediated: number;
  warnings?: string[];
  build_confidence?: string;
}

export interface ReportDoc {
  schema_version: string;
  report_id: string;
  metadata: {
    tool_version: string;
    started_at: string;
    finished_at?: string;
    mode: string;
    host: string;
    offline: boolean;
    complete?: boolean;
    incomplete_reasons?: string[];
    evidence_completeness?: Record<string, { complete: boolean; reasons?: string[] }>;
    errors?: string[];
    skipped_checks?: { check: string; reason: string }[];
    coverage: Coverage;
    policy?: { fail_on_severity?: string; fail_on_kev?: boolean };
  };
  inventory: { asset: Record<string, unknown>; packages: PackageRow[] };
  findings: unknown[];
  summary: {
    total: number;
    by_severity: Record<string, number>;
    by_affected: Record<string, number>;
    kev_count: number;
    actionable: number;
    not_affected: number;
  };
  windows_diagnostics?: WindowsDiagnostics;
}

export type IntelSyncStatus =
  | "not_initialized"
  | "queued"
  | "connecting"
  | "downloading"
  | "validating"
  | "processing"
  | "importing"
  | "indexing"
  | "finalizing"
  | "up_to_date"
  | "stale"
  | "failed"
  | "cancelled"
  | "on_demand"
  | "disabled";

export interface IntelSyncSource {
  source: string;
  name: string;
  description: string;
  depends_on: string;
  status: IntelSyncStatus;
  stage?: string;
  percent: number; // -1 = unknown
  bytes: number;
  expected_bytes: number;
  records: number;
  expected_records: number;
  job_id?: string;
  trigger?: string;
  actor?: string;
  started_at?: string;
  updated_at?: string;
  last_attempt?: string;
  last_success?: string;
  last_error?: string;
  freshness: string; // current | approaching | stale | never | n_a
  dataset_records: number;
  dataset_available: boolean;
  next_scheduled?: string;
}

export interface IntelSyncView {
  sources: IntelSyncSource[];
  running: number;
  up_to_date: number;
  stale: number;
  failed: number;
  never_synced: number;
  readiness: { ready: boolean; notes: string[] };
  updated_at: string;
}

export interface IntelSyncHistoryRow {
  seq: number;
  source: string;
  status: string;
  mode: string;
  started_at: string;
  finished_at: string;
  total_seen: number;
  imported: number;
  updated: number;
  failed: number;
  detail: string;
  trigger: string;
  actor: string;
}

export interface FeedResponse {
  feeds: FeedStatus[];
  counts: { advisories: number; kev: number; epss: number };
  /** Whether the operator's NVD API key is configured (never the key itself). */
  nvd_api_key_configured?: boolean;
}

export interface AgentTask {
  id: string;
  agent_id: string;
  kind: string;
  status: "queued" | "running" | "done" | "failed";
  requested_at: string;
  started_at?: string;
  finished_at?: string;
  note?: string;
  report_id?: string;
}

export interface EnrolledAgent {
  id: string;
  host: string;
  os: string;
  version: string;
  state: "enrolled" | "idle" | "scanning" | "reporting" | "error";
  phase: string;
  percent: number;
  message: string;
  findings: number;
  last_report_id: string;
  enrolled_at: string;
  last_seen?: string;
  seconds_since_seen?: number;
  online: boolean;
  /** True while the agent holds a claim request, i.e. it can accept work now. */
  watching: boolean;
  revoked: boolean;
  /** Current machine hostname reported by an agent whose credential is bound to a different enrolled hostname. */
  hostname_mismatch?: string;
  managed_patching?: boolean;
  managed_patch_ready?: boolean;
  managed_patch_blocked_reason?: string;
  patch_capability?: PatchCapability;
  task?: AgentTask;
}


export interface UpdateSourceState {
  endpoint_id: string;
  host: string;
  agent_id?: string;
  endpoint_os?: string;
  freshness?: string;
  provider: string;
  platform: string;
  source: string;
  status: "fresh_complete" | "partial" | "stale" | "unsupported" | "unreachable" | "unknown";
  reason?: string;
  fresh: boolean;
  fresh_complete: boolean;
  observed_at: string;
  metadata_time?: string;
  report_id?: string;
  task_id?: string;
  task_attempt?: number;
  sequence?: number;
  boot_id?: string;
  candidate_count: number;
}

export interface UpdateObservation {
  catalog_id: string;
  provider: string;
  platform: string;
  source: string;
  endpoint_id: string;
  host: string;
  agent_id?: string;
  endpoint_os?: string;
  source_status: string;
  freshness?: string;
  state: string;
  installed_version?: string;
  offered_version?: string;
  applicability?: string;
  expected_restart?: boolean;
  observed_at: string;
  report_id?: string;
  task_id?: string;
  task_attempt?: number;
  sequence?: number;
  boot_id?: string;
  superseded_by?: string[];
  cves?: string[];
  eligible_for_deployment: boolean;
  blocked_reason?: string;
  adapter_supported?: boolean;
  adapter_blocked_reason?: string;
  disposition_state?: string;
  disposition_raw_state?: string;
  disposition_scope_type?: string;
  disposition_scope_value?: string;
  disposition_reason?: string;
  disposition_expired?: boolean;
  disposition_expired_reason?: string;
  update_id?: string;
  package_name?: string;
  architecture?: string;
  kb?: string;
  target_version?: string;
  title?: string;
  vendor?: string;
  severity?: string;
  canonical_endpoint_id?: string;
}

export interface UpdateCatalogItem {
  id: string;
  identity_key: string;
  provider: string;
  platform: string;
  update_id: string;
  revision?: string;
  package_name?: string;
  architecture?: string;
  kb?: string;
  kbs?: string[];
  product?: string;
  build?: string;
  target_version?: string;
  target_build?: string;
  title?: string;
  vendor?: string;
  classifications?: string[];
  severity: string;
  release_date?: string;
  source?: string;
  metadata_time?: string;
  supersedes?: string[];
  superseded_by?: string[];
  cves?: string[];
  first_seen: string;
  last_seen: string;
  endpoint_count: number;
  fresh_endpoint_count: number;
  deployable_endpoint_count: number;
  state_counts: Record<string, number>;
  source_status_counts: Record<string, number>;
  endpoints?: string[];
  operating_systems?: string[];
  deployable: boolean;
  observations?: UpdateObservation[];
  kev?: boolean;
  kev_cves?: string[];
  deadline?: string;
  overdue?: boolean;
  expected_restart?: boolean;
  kind?: string;
  disposition: UpdateDispositionSummary;
}

export interface UpdateDispositionSummary {
  state: string;
  raw_state?: string;
  scope_type?: string;
  scope_value?: string;
  reason?: string;
  actor?: string;
  policy_revision?: string;
  review_at?: string;
  expires_at?: string;
  updated_at?: string;
  version?: number;
  explicit?: boolean;
  expired?: boolean;
  expired_reason?: string;
  mixed?: boolean;
  endpoint_scoped?: number;
}

export interface UpdateDisposition {
  id: string;
  catalog_id: string;
  identity_key: string;
  provider?: string;
  platform?: string;
  update_id?: string;
  revision?: string;
  scope_type: string;
  scope_value?: string;
  state: string;
  reason?: string;
  actor?: string;
  policy_revision: string;
  review_at?: string;
  expires_at?: string;
  version: number;
  created_at: string;
  updated_at: string;
  effective_state: string;
  expired?: boolean;
  expired_reason?: string;
}

export interface UpdateDispositionResponse {
  disposition: UpdateDisposition;
  created: boolean;
  unchanged: boolean;
  tasks_created: number;
  approval_is_not_deployment_authorization: boolean;
}

export interface UpdateDispositionBulkResponse {
  total: number;
  created: number;
  updated: number;
  unchanged: number;
  tasks_created: number;
  results: { update_id: string; disposition?: UpdateDisposition; created: boolean; unchanged: boolean; error?: string }[];
}

export interface UpdateDetailResponse extends UpdateCatalogItem {
  item: UpdateCatalogItem;
  dispositions?: UpdateDisposition[];
  sources?: UpdateSourceState[];
}

export interface UpdateDispositionInput {
  state: "pending" | "approved" | "held" | "declined";
  scope: { type: "global" | "platform" | "endpoint"; value?: string };
  reason?: string;
  review_at?: string;
  expires_at?: string;
  expected_version?: number;
}

export interface UpdateDispositionBulkInput extends UpdateDispositionInput {
  mode: "explicit_ids" | "all_matching";
  update_ids?: string[];
  exclude_ids?: string[];
  criteria?: Record<string, string | number | boolean | undefined>;
}

export interface EndpointLinks {
  self: string;
  updates?: string;
  report?: string;
  enrollment?: string;
  assessment?: string;
}

export interface EndpointUpdateSummary {
  endpoint_id: string;
  host?: string;
  agent_id?: string;
  endpoint_os?: string;
  provider?: string;
  platform?: string;
  providers?: string[];
  status: string;
  freshness: string;
  reported: boolean;
  stale: boolean;
  reason?: string;
  observed_at?: string;
  metadata_time?: string;
  sources?: UpdateSourceState[];
  counts: {
    total: number;
    offered: number;
    eligible: number;
    excluded: number;
    hidden: number;
    installed: number;
    superseded: number;
    unknown: number;
    required_missing?: number;
    states?: Record<string, number>;
    source_statuses?: Record<string, number>;
  };
}

export interface EndpointGroupFilter {
  os_family?: string[];
  connectivity?: string[];
  lifecycle?: string[];
  assessment_status?: string[];
  freshness?: string[];
  patch_status?: string[];
  compliance?: string[];
  type?: string[];
  arch?: string[];
  distro_id?: string[];
  capabilities?: string[];
  tags?: string[];
  managed?: boolean;
  has_updates?: boolean;
  reboot_pending?: boolean;
  failure?: boolean;
  needs_updates?: boolean;
  needs_attention?: boolean;
  q?: string;
}

export interface EndpointGroupRef {
  id: string;
  name: string;
  mode: string;
  revision: number;
  builtin?: boolean;
  archived?: boolean;
  member_count: number;
  evaluated_at?: string;
}

export interface EndpointGroupInput {
  name?: string;
  description?: string;
  scope?: string;
  mode?: string;
  filter?: EndpointGroupFilter;
  member_ids?: string[];
  exclude_ids?: string[];
  expected_revision?: number;
}

export interface EndpointGroupSummary extends EndpointGroupRef {
  scope: string;
  description: string;
  filter: EndpointGroupFilter;
  member_ids: string[];
  exclude_ids: string[];
  archived: boolean;
  created_by?: string;
  updated_by?: string;
  created_at?: string;
  updated_at?: string;
  archived_at?: string;
  archived_by?: string;
  last_evaluated_at?: string;
  excluded_count: number;
  unresolved_count: number;
}

export interface EndpointGroupRevision {
  group_id: string;
  revision: number;
  scope: string;
  name: string;
  description: string;
  mode: string;
  filter: EndpointGroupFilter;
  member_ids: string[];
  exclude_ids: string[];
  archived: boolean;
  actor: string;
  created_at: string;
}

export interface EndpointGroupDetail extends EndpointGroupSummary {
  revisions?: EndpointGroupRevision[];
}

export interface EndpointGroupMember {
  id: string;
  host: string;
  agent_id?: string;
  type: string;
  os_family: string;
  distro_id?: string;
  arch: string;
  os?: string;
  lifecycle: string;
  connectivity: string;
  assessment_status: string;
  freshness: string;
  patch_status: string;
  compliance: string;
  capabilities?: string[];
  tags?: string[];
  managed_patching: boolean;
  has_updates: boolean;
  reboot_pending: boolean;
  failure: boolean;
  needs_updates: boolean;
  needs_attention: boolean;
}

export interface EndpointGroupExclusion {
  id: string;
  host?: string;
  reason: string;
}

export interface EndpointGroupListResponse {
  items: EndpointGroupSummary[];
  total: number;
  generated_at: string;
}

export interface EndpointGroupMembersResponse {
  group: EndpointGroupSummary;
  revision: number;
  mode: string;
  evaluated_at: string;
  total: number;
  page: number;
  page_size: number;
  pages: number;
  members: EndpointGroupMember[];
  exclusions: EndpointGroupExclusion[];
  unresolved_ids: string[];
}

export interface EndpointGroupPreviewResponse {
  valid: boolean;
  mode: string;
  evaluated_at: string;
  total: number;
  excluded_count: number;
  unresolved_ids: string[];
  page: number;
  page_size: number;
  pages: number;
  members: EndpointGroupMember[];
  exclusions: EndpointGroupExclusion[];
  warnings: string[];
}

export interface EndpointRecord {
  id: string;
  endpoint_id: string;
  type: string;
  identity_basis: string;
  identity_conflict?: boolean;
  identity_conflict_reason?: string;
  agent_id?: string;
  agent_version?: string;
  agent_state?: string;
  capabilities?: string[];
  tags?: string[];
  enrolled_at?: string;
  group?: string;
  groups?: EndpointGroupRef[];
  managed_patching?: boolean;
  host: string;
  enrolled_hostname?: string;
  reported_hostname?: string;
  hostname_mismatch?: boolean;
  hostname_collision?: boolean;
  hostname_collision_with?: string[];
  hostname_status?: string;
  lifecycle: string;
  lifecycle_reason?: string;
  connectivity: string;
  connectivity_reason?: string;
  online?: boolean;
  last_seen?: string;
  last_assessment_at?: string;
  latest_report_id?: string;
  report_count?: number;
  os?: string;
  os_version?: string;
  distro_id?: string;
  os_family?: string;
  arch?: string;
  is_container?: boolean;
  assessment_status: string;
  collection_status: string;
  assessment_freshness: string;
  assessment_complete?: boolean;
  stale?: boolean;
  stale_reason?: string;
  tool_version?: string;
  scan_mode?: string;
  findings?: number;
  actionable?: number;
  critical?: number;
  high?: number;
  kev?: number;
  updates: EndpointUpdateSummary;
  patch_status: string;
  patch_eligible?: boolean;
  patch_ready?: boolean;
  patch_eligibility_reason?: string;
  patch_capability?: PatchCapability;
  reboot_pending?: boolean;
  reboot_pending_known?: boolean;
  reboot_pending_reasons?: string[];
  compliance: string;
  freshness: string;
  needs_updates?: boolean;
  needs_attention?: boolean;
  attention_reasons?: string[];
  legacy_host_route_unambiguous?: boolean;
  links?: EndpointLinks;
}

export interface PatchMetricCoverage {
  total_endpoints: number;
  active_enrolled_endpoints: number;
  eligible_denominator: number;
  not_assessed: number;
  stale_or_partial: number;
  unreachable_or_unsupported: number;
  unknown_evidence: number;
  excluded_endpoints: number;
}

export interface PatchMetricCompliance {
  percent: number | null;
  compliant_endpoints: number;
  non_compliant_endpoints: number;
  denominator: number;
  total_endpoints: number;
  coverage_percent: number | null;
  active_coverage_percent: number | null;
  coverage: PatchMetricCoverage;
  required_updates_count: number;
  required_update_pairs: number;
  required_by_disposition: Record<string, number>;
  pending_approval_required: number;
  pending_approval_endpoints: number;
}

export interface PatchMetricUrgentUpdate {
  catalog_id: string;
  update_id?: string;
  package_name?: string;
  target_version?: string;
  title?: string;
  severity?: string;
  cves?: string[];
  kev: boolean;
  affected_endpoints: number;
  reasons: string[];
  deadline_status: "overdue" | "on_track" | "unknown" | string;
  earliest_deadline?: string;
  overdue: boolean;
}

export interface PatchMetricAttention {
  unique_endpoints: number;
  by_reason: Record<string, number>;
  overlapping_endpoints: number;
  total_reason_assignments: number;
  items: { endpoint_id: string; host: string; reasons: string[] }[];
}

export interface PatchMetricAction {
  priority: number;
  id: string;
  title: string;
  reason: string;
  affected_endpoints: number;
  count: number;
  href: string;
}

export interface PatchMetricTrendPoint {
  date: string;
  captured_at: string;
  compliance_percent: number | null;
  compliant_endpoints: number;
  non_compliant_endpoints: number;
  denominator: number;
  total_endpoints: number;
  endpoints_needing_updates: number;
  urgent_updates: number;
  needs_attention: number;
  required_updates: number;
}

export interface PatchDashboardResponse {
  generated_at: string;
  scope: { type: string; group_id?: string; label: string; group_filter_supported: boolean; note: string };
  policy: { key: string; description: string; required_severities: string[]; require_security_or_cve: boolean };
  compliance: PatchMetricCompliance;
  endpoints_needing_updates: number;
  urgent_updates: number;
  urgent_unknown_deadline_updates: number;
  urgent_affected_endpoints: number;
  urgent_details: PatchMetricUrgentUpdate[];
  needs_attention: PatchMetricAttention;
  required_updates_count: number;
  pending_approval_required: number;
  pending_approval_endpoints: number;
  freshness: {
    fresh_endpoints: number;
    stale_or_partial: number;
    unreachable: number;
    unknown_or_not_assessed: number;
    excluded_endpoints: number;
    latest_update_observed?: string;
  };
  recent_deployments: {
    asset: string;
    action: string;
    target?: string;
    state: string;
    requested_at: string;
    updated_at: string;
    result_note?: string;
    window_end?: string;
  }[];
  actions: PatchMetricAction[];
  onboarding_required: boolean;
  trend: {
    days: number;
    scope_type: string;
    policy_key: string;
    history_available: boolean;
    points: PatchMetricTrendPoint[];
  };
}

export type EndpointOption = Pick<EndpointRecord, "id" | "host" | "lifecycle" | "type" | "connectivity" | "patch_status">;

export interface EndpointSelection {
  mode: string;
  criteria: Record<string, unknown>;
  snapshot_version: string;
  matching_count: number;
  endpoint_ids?: string[];
  query_token?: string;
  review_only: boolean;
  execution_authorization: boolean;
  notice: string;
}

export interface EndpointListResponse {
  items: EndpointRecord[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  counts: {
    total: number;
    lifecycle: Record<string, number>;
    connectivity: Record<string, number>;
    patch_status: Record<string, number>;
    assessment_status: Record<string, number>;
    os_family: Record<string, number>;
    freshness: Record<string, number>;
    types: Record<string, number>;
    failure?: number;
    needs_updates?: number;
    needs_attention?: number;
    compliance?: Record<string, number>;
  };
  snapshot_version: string;
  selection: EndpointSelection;
  criteria: Record<string, unknown>;
  generated_at: string;
}

export interface EndpointHistoryEntry {
  report_id: string;
  host: string;
  finished_at: string;
  mode?: string;
  tool_version?: string;
  findings: number;
  actionable: number;
  kev_count: number;
}

export interface EndpointDetailResponse extends EndpointRecord {
  endpoint: EndpointRecord;
  history: EndpointHistoryEntry[];
}

export interface EndpointSelectionResolution {
  selection: EndpointSelection;
  requested_snapshot_version?: string;
  current_snapshot_version: string;
  drifted: boolean;
  drift_reasons?: string[];
  matched_count: number;
  matched_endpoint_ids: string[];
  missing_endpoint_ids?: string[];
  review_only: boolean;
  execution_authorization: boolean;
}

export interface UpdateCatalogListResponse {
  items: UpdateCatalogItem[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  counts: {
    updates: number;
    endpoints: number;
    observations: number;
    cves: number;
    by_severity: Record<string, number>;
    by_state: Record<string, number>;
    by_source_status: Record<string, number>;
    kev?: number;
    critical?: number;
    overdue?: number;
    reboot_required?: number;
    with_cves?: number;
    non_security?: number;
    pending_approval?: number;
    approved?: number;
    held?: number;
    declined?: number;
    mixed?: number;
    critical_or_kev?: number;
    urgent?: number;
    by_disposition?: Record<string, number>;
    by_platform?: Record<string, number>;
    by_vendor?: Record<string, number>;
    by_classification?: Record<string, number>;
    by_kind?: Record<string, number>;
  };
  filters?: Record<string, unknown>;
  group_scope?: EndpointGroupRef;
  generated: string;
  generated_at?: string;
}

export interface EndpointUpdatesResponse {
  endpoint_id: string;
  host: string;
  agent_id?: string;
  endpoint_os?: string;
  status: string;
  sources: UpdateSourceState[];
  items: UpdateObservation[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  state_counts: Record<string, number>;
  source_status_counts: Record<string, number>;
  counts: Record<string, unknown>;
  generated: string;
}

export interface PatchCapabilityCheck {
  ok: boolean;
  status: "ok" | "blocked" | "unknown";
  reason?: string;
  observed_at: string;
}

export interface ApplicationAdapterCapability {
  app_id: string;
  display_name?: string;
  manager: string;
  channel: string;
  architecture: string;
  adapter_version?: string;
  adapter_check: PatchCapabilityCheck;
  source_reachability: PatchCapabilityCheck;
  metadata_freshness: PatchCapabilityCheck;
  ready: boolean;
  blocked_reason?: string;
  observed_at: string;
}

export interface PatchCapability {
  protocol_version: number;
  service_identity: string;
  elevated: boolean;
  platform: string;
  adapter: string;
  adapter_version: string;
  service: PatchCapabilityCheck;
  privilege: PatchCapabilityCheck;
  adapter_check: PatchCapabilityCheck;
  source_reachability: PatchCapabilityCheck;
  update_data_freshness: PatchCapabilityCheck;
  application_adapters?: ApplicationAdapterCapability[];
  ready: boolean;
  blocked_reason?: string;
  observed_at: string;
}

export interface ScanTargetTask {
  id: string;
  agent_id: string;
  kind: string;
  status: "queued" | "running" | "done" | "failed";
  requested_at: string;
  started_at?: string;
  finished_at?: string;
  note?: string;
  report_id?: string;
}

export interface ScanTarget {
  agent_id: string;
  host: string;
  ip_address?: string;
  os: string;
  os_version?: string;
  group: string;
  tags: string[];
  online: boolean;
  watching: boolean;
  agent_state: string;
  agent_version?: string;
  last_scan?: string;
  scan_status: "never" | "completed" | "failed" | "scanning" | "queued";
  findings: number;
  actionable: number;
  critical: number;
  high: number;
  kev: number;
  severity: "critical" | "high" | "medium" | "low" | "none";
  stale: boolean;
  task?: ScanTargetTask;
}

export interface ScanTargetFacet {
  value: string;
  count: number;
}

export interface ScanTargetsResponse {
  items: ScanTarget[];
  total: number;
  all_total: number;
  page: number;
  page_size: number;
  pages: number;
  facets: {
    os: ScanTargetFacet[];
    groups: ScanTargetFacet[];
    tags: ScanTargetFacet[];
    scan_statuses: ScanTargetFacet[];
  };
}

export interface ScanTargetQuery {
  q?: string;
  os?: string;
  group?: string;
  tag?: string;
  connectivity?: string;
  last_scan?: string;
  severity?: string;
  scan_status?: string;
  sort?: string;
  order?: string;
  page?: number;
  page_size?: number;
}

export interface ScanTargetSummary {
  total: number;
  online: number;
  offline: number;
  scanning: number;
  queued: number;
  failed: number;
  never_scanned: number;
  with_findings: number;
  critical: number;
  high: number;
  critical_or_high: number;
  unavailable: number;
  sample_hosts: string[];
}

export interface ScanBatchResponse {
  batch_id?: string;
  accepted: { agent_id: string; task_id: string; created: boolean }[];
  errors: { agent_id: string; message: string }[];
  created: number;
  already_pending: number;
  failed: number;
}

export interface AgentTaskStatus {
  agent_id: string;
  host: string;
  os?: string;
  online: boolean;
  watching: boolean;
  state: string;
  phase?: string;
  percent?: number;
  task_id: string;
  status: "queued" | "running" | "done" | "failed";
  report_id?: string;
  note?: string;
}

export interface AgentsResponse {
  local: { host: string; version: string; cache_path: string; platform: string; installed: boolean; last_scan?: string };
  endpoints: {
    host: string;
    scan_tool?: string;
    agent_version?: string;
    last_scan: string;
    os: string;
    os_version: string;
    findings: number;
    mode: string;
  }[];
  install: {
    published: boolean;
    version: string;
    base_url: string;
    commands?: Record<string, string>;
    oneoff_commands?: Record<string, string>;
    keeps_available?: boolean;
    build_steps?: string[];
  };
  fleet: {
    server_url: string;
    enroll_token: string;
    reachable_window: string;
    count: number;
    enrolled: EnrolledAgent[];
  };
  managed_mode: boolean;
  managed_note: string;
}

export interface Settings {
  policy: { fail_on: string; fail_on_kev: boolean };
  offline_default: boolean;
  release_base: string;
  cache_path: string;
  tool_version: string;
  token_required: boolean;
  password_required?: boolean;
  webhook_secret_set?: boolean;
  auth?: { required: boolean; session_ttl: string; session_idle_ttl?: string; auth_file: string };
  capabilities: Record<string, boolean>;
}

/**
 * Result of GET /api/auth/session. `required` is false for a loopback server
 * with no credential configured, which is the one case the UI renders without
 * asking for anything.
 */
export interface AuthSession {
  authenticated: boolean;
  required: boolean;
  /** "password" for an account cookie, "token" for the deployment API token. */
  principal?: "password" | "token" | "local" | string;
  username?: string;
  full_name?: string;
  email?: string;
  organization?: string;
  /** Current role, read from the server on each probe. */
  role?: "viewer" | "operator" | "admin" | "";
  permissions?: { read: boolean; write: boolean; admin: boolean };
  expires_at?: string;
  session_ttl?: string;
  session_idle_ttl?: string;
  methods: { password: boolean; token: boolean };
}

/** Self-service account view returned by GET/PATCH /api/account. */
export interface AccountProfile {
  authenticated: boolean;
  principal: "password" | "token" | "local" | string;
  username: string;
  full_name: string;
  display_name: string;
  email: string;
  organization: string;
  role: "" | "viewer" | "operator" | "admin";
  permissions: { read: boolean; write: boolean; admin: boolean };
  application: string;
  created_at?: string;
  updated_at?: string;
  can_edit_profile: boolean;
  can_change_password: boolean;
  security: { session_ttl?: string; session_idle_ttl?: string; active_sessions?: number };
}

export interface AuthSessionInfo {
  id: string;
  username?: string;
  issued_at: string;
  last_seen_at: string;
  expires_at: string;
  current: boolean;
}

export interface AskResponse {
  answer: string;
  citations: { id: string; cve: string; product: string; severity: string; affected: string; advisory_url: string }[];
  grounding: { report_id: string; host: string; generated_by: string; llm_used: boolean; note: string };
}

export class ApiError extends Error {
  status: number;
  code: string;
  /** Parsed error body when the server returned JSON (for typed conflict/diff details). */
  data?: unknown;
  constructor(status: number, code: string, message: string, data?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

/**
 * Turn an API failure into an operator-facing sentence. Raw codes such as
 * `invalid_transition` or backend field names should not be the whole message
 * a dashboard user sees; known conflicts get an actionable explanation while
 * unrecognised errors keep the server's already-readable text.
 */
export function friendlyError(err: unknown, fallback = "The request failed."): string {
  if (err instanceof ApiError) {
    switch (err.code) {
      case "invalid_transition":
        return "This item changed state elsewhere. Reload the page and try again.";
      case "insufficient_role":
        return "Your account role does not allow this action.";
      case "cross_site_request":
        return "This action must be started from the dashboard itself.";
      case "asset_mismatch":
        return "That finding belongs to a different asset than the one selected.";
      case "mode_mismatch":
        return "The automation policy changed. Reload before running it.";
      case "self_promotion":
        return "Administrators cannot change their own role; ask another administrator.";
      case "self_delete":
        return "You cannot delete the account you are signed in with.";
      case "provider_error":
        return err.message || fallback;
    }
    return err.message || fallback;
  }
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

// The legacy browser token key is removed on load. Admin tokens are kept in
// memory only for the current tab, never persisted in localStorage where any
// XSS payload could read them. Password sign-in (HttpOnly cookie) is the
// browser path; scripts and agents use X-Guard-Token directly.
const LEGACY_TOKEN_KEY = "clanker-guard.token";
removeStorage(LEGACY_TOKEN_KEY);
let memoryToken = "";

export function getToken(): string {
  return memoryToken;
}

export function setToken(token: string): void {
  memoryToken = token;
  // Ensure a token left by an older build never lingers in browser storage.
  removeStorage(LEGACY_TOKEN_KEY);
}

// useAsync installs its unmount AbortSignal for the synchronous duration of an
// API call so fetch requests can be canceled without threading an option
// through every client method.
let ambientSignal: AbortSignal | undefined;

export function withAbortSignal<T>(signal: AbortSignal, fn: () => Promise<T>): Promise<T> {
  ambientSignal = signal;
  try {
    return fn();
  } finally {
    ambientSignal = undefined;
  }
}

function fetchWithTimeout(
  path: string,
  init: RequestInit | undefined,
  timeoutMs: number,
): Promise<{ res: Response; cleanup: () => void }> {
  const controller = new AbortController();
  let timedOut = false;
  let abortedByCaller = false;
  const callerSignal = init?.signal ?? ambientSignal;
  const onCallerAbort = () => {
    abortedByCaller = true;
    controller.abort();
  };
  if (callerSignal) {
    if (callerSignal.aborted) {
      abortedByCaller = true;
      controller.abort();
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const cleanup = () => {
    window.clearTimeout(timer);
    callerSignal?.removeEventListener("abort", onCallerAbort);
  };
  return fetch(path, { ...init, headers: init?.headers, signal: controller.signal, credentials: "same-origin" })
    .then((res) => ({ res, cleanup }))
    .catch((err) => {
      cleanup();
      if (timedOut) {
        throw new ApiError(0, "timeout", `The request timed out after ${Math.round(timeoutMs / 1000)}s. Try again.`);
      }
      if (abortedByCaller) throw new ApiError(0, "aborted", "The request was canceled.");
      throw err;
    });
}

async function request<T>(path: string, init?: RequestInit & { timeoutMs?: number }): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  if (init?.body) headers.set("Content-Type", "application/json");
  const token = getToken();
  if (token) headers.set("X-Guard-Token", token);
  const timeoutMs = init?.timeoutMs ?? 30_000;
  const { timeoutMs: _ignored, ...fetchInit } = init ?? {};

  let res: Response;
  let cleanup = () => {};
  try {
    // same-origin: the session cookie is scoped to this origin and must travel
    // with the request. Credentials are never attached to another origin.
    const result = await fetchWithTimeout(path, { ...fetchInit, headers }, timeoutMs);
    res = result.res;
    cleanup = result.cleanup;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(0, "network_error", "Cannot reach the Clanker Guard API. Is `clanker vuln serve` running?");
  }
  try {
    return await finishRequest<T>(path, res);
  } finally {
    cleanup();
  }
}

async function finishRequest<T>(path: string, res: Response): Promise<T> {
  // 401 on the auth endpoints is an ordinary answer (no session yet, wrong
  // password), not "your credential was rejected": dispatching the recovery
  // event for those would re-enter the probe that produced them.
  // /api/health is unauthenticated by design: a 401 from it is not an authentication
  // event, and firing the recovery flow from a liveness probe would sign the operator
  // out over a meaningless response.
  if (res.status === 401 && !path.startsWith("/api/auth/") && path !== "/api/health") {
    window.dispatchEvent(new CustomEvent("guard:unauthorized"));
  }
  if (!res.ok) {
    let code = "http_error";
    let message = `${res.status} ${res.statusText}`;
    let data: unknown;
    try {
      const body = (await res.json()) as { error?: string; code?: string };
      data = body;
      if (body.error) message = body.error;
      if (body.code) code = body.code;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, code, message, data);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === "" || v === false) continue;
    search.set(k, String(v));
  }
  const s = search.toString();
  return s ? `?${s}` : "";
}

/**
 * Fetch a file with the API token and save it.
 *
 * Export endpoints are authenticated, so a plain <a href> would navigate to a
 * 401 JSON body instead of downloading (the browser does not attach custom
 * headers to link navigations). Everything therefore goes through fetch + Blob.
 */
export async function downloadFile(path: string, fallbackName: string): Promise<string> {
  const headers = new Headers();
  const token = getToken();
  if (token) headers.set("X-Guard-Token", token);
  const controller = new AbortController();
  let timedOut = false;
  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, 120_000);
  let res: Response;
  try {
    res = await fetch(path, { headers, credentials: "same-origin", signal: controller.signal });
  } catch {
    window.clearTimeout(timer);
    if (timedOut) throw new ApiError(0, "timeout", "The download timed out. Try again.");
    throw new ApiError(0, "network_error", "Cannot reach the Clanker Guard API.");
  }
  if (!res.ok) {
    window.clearTimeout(timer);
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, "download_failed", message);
  }
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  const filename = match?.[1] ?? fallbackName;
  let blob: Blob;
  try {
    blob = await res.blob();
  } catch {
    if (timedOut) throw new ApiError(0, "timeout", "The download timed out. Try again.");
    throw new ApiError(0, "download_failed", "The download did not finish.");
  } finally {
    window.clearTimeout(timer);
  }
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  // Revoke on the next tick so Safari has time to start the download.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}

export type ReportExportFormat = "json" | "markdown" | "sarif" | "html" | "csv" | "cyclonedx";

export async function downloadReportExport(id: string, format: ReportExportFormat): Promise<string> {
  const ext = format === "markdown" ? "md" : format;
  // The inventory exports carry their own names: a CSV of installed software is
  // not "the report".
  const fallback =
    format === "csv"
      ? `clanker-guard-${id}-software.csv`
      : format === "cyclonedx"
        ? `clanker-guard-${id}.cdx.json`
        : `clanker-guard-${id}.${ext}`;
  return downloadFile(`/api/reports/${encodeURIComponent(id)}/export?format=${format}`, fallback);
}

/**
 * Environment-wide software asset list: every host with a stored assessment, one
 * row per installed package. CSV for asset registers/CMDB imports, CycloneDX for
 * SBOM tooling (one host at a time).
 */
export async function downloadSoftwareInventory(options: { format: "csv" | "cyclonedx"; host?: string }): Promise<string> {
  const params = new URLSearchParams({ format: options.format });
  if (options.host) params.set("host", options.host);
  const fallback =
    options.format === "cyclonedx"
      ? `clanker-guard-software-${options.host ?? "inventory"}.cdx.json`
      : "clanker-guard-software-inventory.csv";
  return downloadFile(`/api/software/export?${params.toString()}`, fallback);
}

export type PatchReportKind = "coverage" | "compliance" | "urgent" | "attention" | "deployments" | "installed" | "receipts";

export interface PatchReportColumn {
  key: string;
  label: string;
}

export interface PatchReportFilters {
  group?: string;
  policy?: string;
  os?: string;
  status?: string;
  severity?: string;
  from?: string;
  to?: string;
  q?: string;
}

export interface PatchReportPayload {
  kind: PatchReportKind;
  generated_at: string;
  snapshot_id?: string;
  digest?: string;
  timezone: string;
  scope: PatchDashboardResponse["scope"];
  policy: PatchDashboardResponse["policy"] & { source?: string };
  filters: PatchReportFilters;
  columns: PatchReportColumn[];
  rows: Record<string, string>[];
  total: number;
  page?: number;
  page_size?: number;
  summary?: Record<string, unknown>;
  items?: unknown;
  trend?: PatchDashboardResponse["trend"];
}

export interface PatchReportSnapshotMeta {
  id: string;
  kind: PatchReportKind;
  scope_key: string;
  policy_key: string;
  filter_key: string;
  generated_at: string;
  created_by?: string;
  row_count: number;
  digest: string;
}

export async function downloadPatchReport(params: PatchReportFilters & {
  kind: PatchReportKind;
  format: "csv" | "json";
  snapshot_id?: string;
}): Promise<string> {
  return downloadFile(`/api/patch/reports/export${qs(params as unknown as Record<string, string | number | boolean | undefined>)}`, `clanker-guard-patch-${params.kind}.${params.format}`);
}

export async function downloadFeedbackExport(): Promise<string> {
  return downloadFile("/api/feedback/export", "clanker-guard-feedback.json");
}

export const api = {
  meta: () => request<Meta>("/api/meta"),
  health: () => request<{ status: string; version?: string; uptime?: string }>("/api/health"),
  // Auth: the session probe is deliberately unauthenticated so the login screen
  // can tell "needs sign-in" from "unreachable" before it has credentials.
  session: () => request<AuthSession>("/api/auth/session"),
  login: (username: string, password: string) =>
    request<AuthSession>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ authenticated: boolean }>("/api/auth/logout", { method: "POST" }),
  sessions: () =>
    request<{ sessions: AuthSessionInfo[]; session_ttl: string; session_idle_ttl: string }>("/api/auth/sessions"),
  logoutAll: () =>
    request<{ authenticated: boolean; revoked: number }>("/api/auth/logout-all", { method: "POST" }),
  account: () => request<AccountProfile>("/api/account"),
  updateAccount: (body: { full_name?: string; email?: string; organization?: string }) =>
    request<AccountProfile>("/api/account", { method: "PATCH", body: JSON.stringify(body) }),
  changePassword: (body: { current_password: string; new_password: string }) =>
    request<{ changed: boolean; sessions_invalidated: boolean; expires_at?: string }>("/api/account/password", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  revokeOtherSessions: () =>
    request<{ revoked: number; current_kept: boolean }>("/api/account/sessions/revoke-others", { method: "POST" }),
  revokeUserSessions: (username: string) =>
    request<{ username: string; revoked: number }>(
      `/api/users/${encodeURIComponent(username)}/sessions/revoke`,
      { method: "POST" },
    ),
  overview: () => request<Overview>("/api/overview"),
  assets: () => request<{ items: Asset[]; total: number }>("/api/assets"),
  asset: (host: string) => request<AssetDetail>(`/api/assets/${encodeURIComponent(host)}`),
  assetTrends: (host: string, range: TrendRange = "30d") =>
    request<AssetTrendsResponse>(`/api/assets/${encodeURIComponent(host)}/vulnerability-trends?range=${encodeURIComponent(range)}`),
  vulnerabilities: (params: {
    q?: string;
    severity?: string;
    applicability?: string;
    /** os | application | service */
    category?: string;
    kev?: boolean;
    fix?: string;
    asset?: string;
    sort?: string;
    order?: string;
    limit?: number;
    offset?: number;
  }) => request<VulnList>(`/api/vulnerabilities${qs(params)}`),
  vulnerability: (id: string) => request<Vulnerability>(`/api/vulnerabilities/${encodeURIComponent(id)}`),
  scans: () => request<{ jobs: Job[]; runs: RunSummary[]; active: number; runs_truncated?: boolean; runs_limit?: number }>("/api/scans"),
  scan: (id: string) => request<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`),
  startScan: (body: {
    kind: "local" | "network" | "sbom";
    offline?: boolean;
    include_not_affected?: boolean;
    fail_on?: string;
    fail_on_kev?: boolean;
    // network
    scope_yaml?: string;
    scope_file?: string;
    targets?: string[];
    authorized?: boolean;
    // software / container
    sbom_path?: string;
    image?: string;
  }) => request<Job>("/api/scans", { method: "POST", body: JSON.stringify(body) }),
  cancelScan: (id: string) => request<{ id: string; status: string }>(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  reports: () => request<{ items: RunSummary[]; total: number; limit?: number; truncated?: boolean }>("/api/reports"),
  report: (id: string) => request<ReportDoc>(`/api/reports/${encodeURIComponent(id)}`),
  exportUrl: (id: string, format: "json" | "markdown" | "sarif" | "html") =>
    `/api/reports/${encodeURIComponent(id)}/export?format=${format}`,
  feeds: () => request<FeedResponse>("/api/feeds"),
  intelSync: () => request<IntelSyncView>("/api/intel/sync"),
  intelSyncHistory: (params: { source?: string; outcome?: string; limit?: number }) =>
    request<{ items: IntelSyncHistoryRow[]; total: number }>(`/api/intel/sync/history${qs(params)}`),
  intelSyncStart: (source: string) =>
    request<{ job_id: string; source: string; accepted: boolean }>(`/api/intel/sync/${encodeURIComponent(source)}`, {
      method: "POST",
    }),
  intelSyncCancel: (source: string) =>
    request<{ cancelled: boolean }>(`/api/intel/sync/${encodeURIComponent(source)}/cancel`, { method: "POST" }),
  nvdKey: (apiKey: string) =>
    request<{ configured: boolean }>("/api/settings/nvd-key", {
      method: "PUT",
      body: JSON.stringify({ api_key: apiKey }),
    }),
  updateFeeds: () => request<Job>("/api/feeds/update", { method: "POST" }),
  agents: () => request<AgentsResponse>("/api/agents"),
  // Remediation orchestration
  // AI providers, credentials and issue automation. Credentials are write-only from the
  // browser's point of view: the API returns a mask, never the key.
  aiSettings: () => request<AIState>("/api/settings/ai"),
  saveAISettings: (body: Partial<Pick<AISettings, "provider" | "model" | "reasoning_effort" | "endpoint" | "api_version" | "allow_preview">>) =>
    request<{ settings: AISettings; credential: AICredential }>("/api/settings/ai", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  saveAICredential: (provider: string, api_key: string) =>
    request<{ credential: AICredential }>("/api/settings/ai/credential", {
      method: "PUT",
      body: JSON.stringify({ provider, api_key }),
    }),
  deleteAICredential: (provider: string) =>
    request<{ credential: AICredential }>(`/api/settings/ai/credential?provider=${encodeURIComponent(provider)}`, {
      method: "DELETE",
    }),
  testAI: () =>
    request<{ connected: boolean; detail: string; settings: AISettings }>("/api/settings/ai/test", { method: "POST" }),
  // GET is cache-only and side-effect free. Refreshing the provider catalog is an
  // explicit admin POST.
  aiModels: (provider: string) =>
    request<{ provider: string; models: AIModel[]; total: number; stale: boolean; source: string; warning?: string; fetched_at?: string }>(
      `/api/settings/ai/models?provider=${encodeURIComponent(provider)}`,
    ),
  refreshAIModels: (provider: string) =>
    request<{ provider: string; models: AIModel[]; total: number; stale: boolean; source: string; warning?: string; fetched_at?: string }>(
      "/api/settings/ai/models/refresh",
      { method: "POST", body: JSON.stringify({ provider }) },
    ),
  automation: () =>
    request<{ config: AutomationConfig; modes: AutomationMode[]; store_dir: string; gitlab_project: number }>(
      "/api/settings/automation",
    ),
  saveAutomation: (config: AutomationConfig) =>
    request<{ config: AutomationConfig }>("/api/settings/automation", { method: "PUT", body: JSON.stringify(config) }),
  previewIssue: (finding_id: string) =>
    request<AutomationResult>("/api/settings/automation/preview", {
      method: "POST",
      body: JSON.stringify({ finding_id }),
    }),
  runAutomation: (mode: AutomationMode, confirm: boolean) =>
    request<{ mode: AutomationMode; results: AutomationResult[]; created: number; total: number }>(
      "/api/settings/automation/run",
      { method: "POST", body: JSON.stringify({ mode, confirm }) },
    ),
  automationAudit: (limit = 100) =>
    request<{ entries: AutomationAuditEntry[]; total: number }>(`/api/settings/automation/audit?limit=${limit}`),
  remediationSummary: () => request<RemediationSummary>("/api/remediation/summary"),
  remediation: (params: { team?: string; state?: string; owner?: string; asset?: string; overdue?: boolean } = {}) =>
    request<{ items: RemediationItem[]; total: number }>(`/api/remediation${qs(params)}`),
  ownership: (asset: string) => request<Ownership>(`/api/ownership/${encodeURIComponent(asset)}`),
  acceptRisk: (id: string, body: { reason: string; days?: number; until?: string }) =>
    request<{ item: RemediationItem }>(`/api/remediation/${encodeURIComponent(id)}/accept`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  verifyRemediation: (id: string, body: { report_id?: string } = {}) =>
    request<{ item: RemediationItem }>(`/api/remediation/${encodeURIComponent(id)}/verify`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  fixVerifySummary: () => request<FixVerifySummary>("/api/fix-verify/summary"),
  fixVerifyPlan: (
    params: { readiness?: string; asset?: string; severity?: string; q?: string; page?: number; page_size?: number } = {},
  ) => request<FixPlanResponse>(`/api/fix-verify/plan${qs(params)}`),
  fixVerifyAction: (id: string) => request<FixActionDetail>(`/api/fix-verify/actions/${encodeURIComponent(id)}`),
  applyFixVerifyAction: (id: string, body: { note?: string } = {}) =>
    request<{ action: FixVerifyAction; plan: FixPlan }>(`/api/fix-verify/actions/${encodeURIComponent(id)}/apply`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  rescanFixVerifyAsset: (asset: string) =>
    request<{ asset: string; agent_id: string; task: { id: string; status: string }; created: boolean }>(
      `/api/fix-verify/assets/${encodeURIComponent(asset)}/rescan`,
      { method: "POST", body: "{}" },
    ),
  fixVerifyVerification: (asset?: string) =>
    request<FixVerifyVerification>(`/api/fix-verify/verification${qs({ asset })}`),
  fixVerifyProof: (days = 30) => request<ProofMetrics>(`/api/fix-verify/proof${qs({ days })}`),
  fixVerifyReceipts: (
    params: { outcome?: string; asset?: string; action?: string; item?: string; days?: number; limit?: number; offset?: number } = {},
  ) => request<{ items: VerificationReceipt[]; total: number }>(`/api/fix-verify/receipts${qs(params)}`),
  fixVerifyReceipt: (id: string) =>
    request<{ receipt: VerificationReceipt }>(`/api/fix-verify/receipts/${encodeURIComponent(id)}`),
  fixVerifyExceptions: () => request<FixVerifyExceptions>("/api/fix-verify/exceptions"),

  updates: (params?: Record<string, string | number | boolean | undefined>) =>
    request<UpdateCatalogListResponse>(`/api/updates${qs(params ?? {})}`),
  update: (id: string) => request<UpdateDetailResponse>(`/api/updates/${encodeURIComponent(id)}`),
  updateDispositions: (id: string) =>
    request<{ update_id: string; disposition: UpdateDispositionSummary; items: UpdateDisposition[] }>(
      `/api/update-dispositions/${encodeURIComponent(id)}`,
    ),
  setUpdateDisposition: (id: string, body: UpdateDispositionInput) =>
    request<UpdateDispositionResponse>(`/api/updates/${encodeURIComponent(id)}/disposition`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  bulkUpdateDispositions: (body: UpdateDispositionBulkInput) =>
    request<UpdateDispositionBulkResponse>("/api/updates/dispositions/bulk", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  endpoints: (params?: Record<string, string | number | boolean | undefined>) =>
    request<EndpointListResponse>(`/api/endpoints${qs(params ?? {})}`),
  endpoint: (id: string) => request<EndpointDetailResponse>(`/api/endpoints/${encodeURIComponent(id)}`),
  resolveEndpointSelection: (body: {
    query_token?: string;
    snapshot_version?: string;
    expected_count?: number;
    ids?: string[];
    criteria?: Record<string, string | number | boolean | undefined>;
  }) =>
    request<EndpointSelectionResolution>("/api/endpoints/selection", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  groups: (params?: { include_archived?: boolean }) =>
    request<EndpointGroupListResponse>(`/api/groups${qs(params ?? {})}`),
  group: (id: string) => request<EndpointGroupDetail>(`/api/groups/${encodeURIComponent(id)}`),
  groupMembers: (id: string, params?: { page?: number; page_size?: number }) =>
    request<EndpointGroupMembersResponse>(`/api/groups/${encodeURIComponent(id)}/members${qs(params ?? {})}`),
  previewGroup: (body: EndpointGroupInput) =>
    request<EndpointGroupPreviewResponse>("/api/groups/preview", { method: "POST", body: JSON.stringify(body) }),
  createGroup: (body: EndpointGroupInput) =>
    request<EndpointGroupSummary>("/api/groups", { method: "POST", body: JSON.stringify(body) }),
  updateGroup: (id: string, body: EndpointGroupInput) =>
    request<EndpointGroupSummary>(`/api/groups/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }),
  archiveGroup: (id: string, expectedRevision?: number) =>
    request<EndpointGroupSummary>(`/api/groups/${encodeURIComponent(id)}/archive`, {
      method: "POST", body: JSON.stringify(expectedRevision ? { expected_revision: expectedRevision } : {}),
    }),
  endpointUpdates: (asset: string, params?: Record<string, string | number | boolean | undefined>) =>
    request<EndpointUpdatesResponse>(`/api/updates/endpoints/${encodeURIComponent(asset)}${qs(params ?? {})}`),
  requestAgentUpdateRefresh: (agentId: string, force = false) =>
    request<{ task: AgentTask; created: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/update-refresh`, {
      method: "POST", body: JSON.stringify({ force }),
    }),
  requestUpdatesRefresh: (body: { agent_ids?: string[]; asset?: string; group?: string; force?: boolean }) =>
    request<{ requested: number; created: number; existing: number; tasks: AgentTask[]; skipped: Record<string, number> }>("/api/updates/refresh", {
      method: "POST", body: JSON.stringify(body),
    }),
  patchStatus: () => request<PatchStatus>("/api/patch/status"),
  patchDashboard: (params?: Record<string, string | number | boolean | undefined>) =>
    request<PatchDashboardResponse>(`/api/patch/dashboard${qs(params ?? {})}`),
  patchReport: (params: PatchReportFilters & { kind: PatchReportKind; page?: number; page_size?: number; snapshot_id?: string }) =>
    request<PatchReportPayload>(`/api/patch/reports${qs(params as unknown as Record<string, string | number | boolean | undefined>)}`),
  patchReportSnapshots: (params?: { kind?: PatchReportKind; from?: string; to?: string; limit?: number }) =>
    request<{ items: PatchReportSnapshotMeta[]; total: number; limit: number; timezone: string }>(`/api/patch/reports/snapshots${qs(params ?? {})}`),
  patchPolicy: () => request<{ policy: PatchPolicy }>("/api/patch/policy"),
  policies: () => request<PatchPolicyListResponse>("/api/policies"),
  policy: (id: string) => request<PatchPolicyDetail>(`/api/policies/${encodeURIComponent(id)}`),
  previewPolicy: (body: { template_key?: string; config?: PatchPolicyConfig; after?: string; count?: number }) =>
    request<PatchPolicyPreviewResponse>("/api/policies/preview", { method: "POST", body: JSON.stringify(body) }),
  createPolicy: (body: PatchPolicyInput) =>
    request<PatchPolicyDetail>("/api/policies", { method: "POST", body: JSON.stringify(body) }),
  updatePolicy: (id: string, body: PatchPolicyInput) =>
    request<PatchPolicyDetail>(`/api/policies/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }),
  approvePolicy: (id: string, expectedRevision?: number) =>
    request<PatchPolicyDetail>(`/api/policies/${encodeURIComponent(id)}/approve`, {
      method: "POST", body: JSON.stringify(expectedRevision ? { expected_revision: expectedRevision } : {}),
    }),
  pausePolicy: (id: string) =>
    request<{ policy: PatchPolicyDetail; in_flight_notice: string }>(`/api/policies/${encodeURIComponent(id)}/pause`, { method: "POST", body: "{}" }),
  resumePolicy: (id: string) =>
    request<PatchPolicyDetail>(`/api/policies/${encodeURIComponent(id)}/resume`, { method: "POST", body: "{}" }),
  archivePolicy: (id: string) =>
    request<PatchPolicyDetail>(`/api/policies/${encodeURIComponent(id)}/archive`, { method: "POST", body: "{}" }),
  policyOccurrences: (id: string) =>
    request<{ policy_id: string; items: PatchPolicyOccurrence[]; total: number }>(`/api/policies/${encodeURIComponent(id)}/occurrences`),
  patchRollouts: () => request<{ items: PatchRolloutView[]; total: number; generated_at: string }>("/api/patch/rollouts"),
  patchRollout: (id: string) => request<PatchRolloutView>(`/api/patch/rollouts/${encodeURIComponent(id)}`),
  pausePatchRollout: (id: string, reason: string) =>
    request<PatchRolloutView>(`/api/patch/rollouts/${encodeURIComponent(id)}/pause`, { method: "POST", body: JSON.stringify({ reason }) }),
  resumePatchRollout: (id: string, reason: string) =>
    request<PatchRolloutView>(`/api/patch/rollouts/${encodeURIComponent(id)}/resume`, { method: "POST", body: JSON.stringify({ reason }) }),
  pausePatchRolloutUpdate: (id: string, catalogID: string, body: { revision: string; reason: string }) =>
    request<PatchRolloutView>(`/api/patch/rollouts/${encodeURIComponent(id)}/updates/${encodeURIComponent(catalogID)}/pause`, { method: "POST", body: JSON.stringify(body) }),
  resumePatchRolloutUpdate: (id: string, catalogID: string, body: { revision: string; reason: string }) =>
    request<PatchRolloutView>(`/api/patch/rollouts/${encodeURIComponent(id)}/updates/${encodeURIComponent(catalogID)}/resume`, { method: "POST", body: JSON.stringify(body) }),
  savePatchPolicy: (policy: PatchPolicy) =>
    request<{ policy: PatchPolicy }>("/api/patch/policy", { method: "PUT", body: JSON.stringify(policy) }),
  patchOperations: (params?: { asset?: string; campaign_id?: string; agent_id?: string; status?: string; q?: string; limit?: number; cursor?: string }) =>
    request<PatchOperationListResponse>(`/api/patch/operations${qs(params ?? {})}`),
  exportPatchOperations: async (params: { asset?: string; campaign_id?: string; agent_id?: string; status?: string; q?: string; format?: "csv" | "json" }) =>
    downloadFile(`/api/patch/operations/export${qs({ ...params, format: params.format ?? "csv" })}`, `clanker-guard-patch-operations.${params.format ?? "csv"}`),
  patchOperation: (id: string) => request<{ operation: PatchOperation }>(`/api/patch/operations/${encodeURIComponent(id)}`),
  patchOperationAttempts: (id: string) =>
    request<{ items: PatchAttempt[]; total: number }>(`/api/patch/operations/${encodeURIComponent(id)}/attempts`),
  requestManagedOperation: (actionId: string) =>
    request<{ operation: PatchOperation }>(`/api/fix-verify/actions/${encodeURIComponent(actionId)}/operations`, {
      method: "POST",
      body: "{}",
    }),
  approvePatchOperation: (id: string, body: PatchApprovalInput) =>
    request<{ operation: PatchOperation }>(`/api/patch/operations/${encodeURIComponent(id)}/approve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  cancelPatchOperation: (id: string) =>
    request<{ operation: PatchOperation }>(`/api/patch/operations/${encodeURIComponent(id)}/cancel`, { method: "POST", body: "{}" }),
  retryPatchOperation: (id: string, body: PatchApprovalInput = { window_start: "", window_end: "" }) =>
    request<{ operation: PatchOperation }>(`/api/patch/operations/${encodeURIComponent(id)}/retry`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  rollbackPatchOperation: (id: string, body: { reason?: string; window_start?: string; window_end?: string; scheduled_for?: string; reboot_policy?: string } = {}) =>
    request<{ operation: PatchOperation }>(`/api/patch/operations/${encodeURIComponent(id)}/rollback`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patchCampaigns: (params?: { scope?: string; state?: string; q?: string; group?: string; limit?: number; cursor?: string }) =>
    request<PatchCampaignListResponse>(`/api/patch/campaigns${qs(params ?? {})}`),
  patchCampaign: (id: string) =>
    request<PatchCampaignDetail>(`/api/patch/campaigns/${encodeURIComponent(id)}`),
  pausePatchCampaign: (id: string) =>
    request<{ campaign: PatchCampaign }>(`/api/patch/campaigns/${encodeURIComponent(id)}/pause`, { method: "POST", body: "{}" }),
  resumePatchCampaign: (id: string) =>
    request<{ campaign: PatchCampaign }>(`/api/patch/campaigns/${encodeURIComponent(id)}/resume`, { method: "POST", body: "{}" }),
  cancelPatchCampaign: (id: string) =>
    request<{ campaign: PatchCampaign }>(`/api/patch/campaigns/${encodeURIComponent(id)}/cancel`, { method: "POST", body: "{}" }),
  createPatchCampaign: (body: {
    name: string;
    operation_ids: string[];
    window_start: string;
    window_end: string;
    scheduled_for?: string;
    max_concurrency: number;
    canary_count: number;
    reboot_policy: string;
    stop_on_failure: boolean;
  }) =>
    request<{ campaign: PatchCampaign }>("/api/patch/campaigns", { method: "POST", body: JSON.stringify(body) }),
  createPatchCampaignFromActions: (body: {
    action_ids?: string[];
    scope?: { asset?: string; severity?: string; q?: string; readiness?: "ready" };
    name: string;
    window_start: string;
    window_end: string;
    scheduled_for?: string;
    max_concurrency: number;
    canary_count: number;
    reboot_policy: string;
    stop_on_failure: boolean;
  }) =>
    request<{ campaign: PatchCampaign; created: number; skipped?: Record<string, number>; canary_shortfall?: string }>(
      "/api/patch/campaigns/from-actions",
      { method: "POST", body: JSON.stringify(body) },
    ),
  createDeploymentPreview: (body: DeploymentPreviewRequest) =>
    request<DeploymentPreviewResponse>("/api/patch/deployments/preview", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deploymentPreview: (id: string) =>
    request<DeploymentPreviewResponse>(`/api/patch/deployments/previews/${encodeURIComponent(id)}`),
  confirmDeploymentPreview: (id: string, body: DeploymentConfirmRequest) =>
    request<DeploymentConfirmResponse>(`/api/patch/deployments/previews/${encodeURIComponent(id)}/confirm`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  remediationGroups: (params: { team?: string; state?: string; owner?: string; asset?: string; overdue?: boolean } = {}) =>
    request<{ items: RemediationGroup[]; total: number; findings: number }>(`/api/remediation/groups${qs(params)}`),
  metrics: () => request<ProcessMetrics>("/api/metrics"),
  runMaintenance: () => request<{ ok: boolean }>("/api/maintenance/run", { method: "POST" }),
  backup: () => request<{ path: string; name: string }>("/api/maintenance/backup", { method: "POST" }),
  accessMe: () => request<AccessMe>("/api/access/me"),
  users: () => request<{ items: Account[]; total: number; note?: string }>("/api/users"),
  createUser: (body: {
    username: string;
    password: string;
    role: string;
    full_name?: string;
    email?: string;
    organization?: string;
  }) => request<{ user: Account }>("/api/users", { method: "POST", body: JSON.stringify(body) }),
  updateUser: (username: string, body: { role?: string; disabled?: boolean; password?: string }) =>
    request<{ user: Account }>(`/api/users/${encodeURIComponent(username)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteUser: (username: string) =>
    request<{ deleted: string }>(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" }),
  /** Claim or risk-accept every open finding behind one upgrade. */
  remediationGroupAction: (body: {
    asset: string;
    product: string;
    fixed_version: string;
    item_ids?: string[];
    action: "claim" | "accept";
    reason?: string;
    days?: number;
  }) => request<{ changed: number; action: string }>("/api/remediation/groups/action", { method: "POST", body: JSON.stringify(body) }),
  audit: (opts: { limit?: number; action?: string; actor?: string } = {}) =>
    request<{ items: AuditEntry[]; total: number; actions: string[] }>(
      `/api/audit${qs({ limit: opts.limit, action: opts.action, actor: opts.actor })}`,
    ),
  gitlabConfig: () => request<GitLabConfig>("/api/integrations/gitlab"),
  saveGitLab: (body: {
    enabled?: boolean;
    url?: string;
    token?: string;
    clear_token?: boolean;
    project_id?: number;
    labels?: string[];
    assignee?: string;
    timeout_seconds?: number;
    allow_insecure_http?: boolean;
  }) => request<GitLabConfig>("/api/integrations/gitlab", { method: "PUT", body: JSON.stringify(body) }),
  testGitLab: (body: { url?: string; token?: string; project_id?: number; allow_insecure_http?: boolean } = {}) =>
    request<GitLabVerifyResult>("/api/integrations/gitlab/test", { method: "POST", body: JSON.stringify(body) }),
  gitlabProjects: (search?: string) =>
    request<{ items: GitLabProject[]; total: number }>(
      `/api/integrations/gitlab/projects${qs({ search })}`,
    ),
  gitlabUsers: (search?: string) =>
    request<{ items: { id: number; username: string; name: string }[]; total: number }>(
      `/api/integrations/gitlab/users${qs({ search })}`,
    ),
  gitlabPreview: (findingId: string) =>
    request<{
      title: string;
      description: string;
      plan: RemediationPlan;
      labels: string[];
      label_field: string;
      project_id: number;
      finding_key: string;
    }>(
      "/api/integrations/gitlab/preview",
      { method: "POST", body: JSON.stringify({ finding_id: findingId }) },
    ),
  createGitLabTicket: (body: {
    finding_id: string;
    project_id?: number;
    title?: string;
    description?: string;
    labels?: string[];
    assignee_id?: number;
  }) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string }>(
      "/api/integrations/gitlab/tickets",
      { method: "POST", body: JSON.stringify(body) },
    ),
  /** One ticket per remediation action (a Windows KB, or a product upgrade). */
  createGitLabGroupTicket: (body: { asset: string; product: string; fixed_version: string; item_ids?: string[] }) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string; cves: number }>(
      "/api/integrations/gitlab/group-tickets",
      { method: "POST", body: JSON.stringify(body) },
    ),
  ticketingGroupTicket: (
    provider: string,
    body: { asset: string; product: string; fixed_version: string; item_ids?: string[] },
  ) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string; cves: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/group-ticket`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  refreshGitLabTicket: (id: string) =>
    request<{ ticket: GitLabTicket }>(`/api/integrations/gitlab/tickets/${encodeURIComponent(id)}/refresh`, {
      method: "POST",
    }),
  // Provider-neutral ticketing API (GitLab and GitHub Issues adapters).
  ticketingProviders: () =>
    request<{ items: TicketingProviderInfo[]; total: number }>("/api/integrations/ticketing/providers"),
  ticketingConfig: (provider: string) =>
    request<GitLabConfig>(`/api/integrations/ticketing/${encodeURIComponent(provider)}`),
  saveTicketing: (provider: string, body: TicketingUpdate) =>
    request<GitLabConfig>(`/api/integrations/ticketing/${encodeURIComponent(provider)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  testTicketing: (
    provider: string,
    body: { url?: string; token?: string; project_id?: number; repository?: string; allow_insecure_http?: boolean } = {},
  ) =>
    request<GitLabVerifyResult>(`/api/integrations/ticketing/${encodeURIComponent(provider)}/test`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  ticketingProjects: (provider: string, search?: string) =>
    request<{ items: GitLabProject[]; total: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/projects${qs({ search })}`,
    ),
  ticketingUsers: (provider: string, search?: string) =>
    request<{ items: { id: number; username: string; name: string }[]; total: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/users${qs({ search })}`,
    ),
  ticketingPreview: (provider: string, findingId: string) =>
    request<{
      provider?: string;
      title: string;
      description: string;
      plan: RemediationPlan;
      labels: string[];
      label_field: string;
      project_id: number;
      repository?: string;
      target_id?: string;
      finding_key: string;
    }>(`/api/integrations/ticketing/${encodeURIComponent(provider)}/preview`, {
      method: "POST",
      body: JSON.stringify({ finding_id: findingId }),
    }),
  createTicketingTicket: (
    provider: string,
    body: {
      finding_id: string;
      project_id?: number;
      repository?: string;
      target_id?: string;
      title?: string;
      description?: string;
      labels?: string[];
      assignee_id?: number;
      assignee?: string;
    },
  ) =>
    request<{ ticket: GitLabTicket; created: boolean; reused: boolean; message: string }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  ticketingTickets: (provider: string, findingKey?: string) =>
    request<{ items: GitLabTicket[]; total: number }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets${qs({ finding_key: findingKey })}`,
    ),
  refreshTicketingTicket: (provider: string, id: string) =>
    request<{ ticket: GitLabTicket }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/refresh`,
      { method: "POST" },
    ),
  closeTicketingTicket: (provider: string, id: string) =>
    request<{ ticket: GitLabTicket }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/close`,
      { method: "POST" },
    ),
  reopenTicketingTicket: (provider: string, id: string) =>
    request<{ ticket: GitLabTicket }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/reopen`,
      { method: "POST" },
    ),
  commentTicketingTicket: (provider: string, id: string, body: string) =>
    request<{ ok: boolean }>(
      `/api/integrations/ticketing/${encodeURIComponent(provider)}/tickets/${encodeURIComponent(id)}/comments`,
      { method: "POST", body: JSON.stringify({ body }) },
    ),
  ownershipOverview: (opts: { triage?: boolean } = {}) =>
    request<{ items: AssetOwnershipRow[]; total: number }>(`/api/ownership${qs({ triage: opts.triage })}`),
  bulkOwnership: (body: {
    assets: string[];
    team: string;
    owner?: string;
    exposure?: string;
    environment?: string;
    criticality?: string;
    contact?: string;
  }) =>
    request<{ updated: string[]; failed: Record<string, string>; total: number }>("/api/ownership/bulk", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  saveOwnership: (asset: string, body: Partial<Ownership>) =>
    request<Ownership>(`/api/ownership/${encodeURIComponent(asset)}`, { method: "PUT", body: JSON.stringify(body) }),
  updateRemediation: (id: string, body: { team?: string; owner?: string; state?: RemediationState; notes?: string }) =>
    request<{ item: RemediationItem }>(`/api/remediation/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  agentEvents: (id: string) =>
    request<{ agent: EnrolledAgent; tasks?: AgentTask[]; events: { at: string; state: string; phase: string; percent: number; message: string }[] }>(
      `/api/agents/${encodeURIComponent(id)}/events`,
    ),
  scanTargets: (params: ScanTargetQuery = {}) =>
    request<ScanTargetsResponse>(`/api/scan-targets${qs(params as Record<string, string | number | boolean | undefined>)}`),
  scanTargetIds: (params: ScanTargetQuery = {}) =>
    request<{ ids: string[]; total: number }>(
      `/api/scan-targets${qs({ ...params, ids_only: 1 } as Record<string, string | number | boolean | undefined>)}`,
    ),
  scanTargetSummary: (agentIds: string[]) =>
    request<ScanTargetSummary>("/api/scan-targets/summary", {
      method: "POST",
      body: JSON.stringify({ agent_ids: agentIds }),
    }),
  queueAgentScan: (id: string) =>
    request<{ task: AgentTask; created: boolean }>(`/api/agents/${encodeURIComponent(id)}/scan`, { method: "POST" }),
  agentBatchStatus: (batchId: string) =>
    request<{ items: AgentTaskStatus[] }>(`/api/scan-batches/${encodeURIComponent(batchId)}`),
  cancelAgentScanBatch: (batchId: string) =>
    request<{ cancelled: number }>(`/api/scan-batches/${encodeURIComponent(batchId)}/cancel`, { method: "POST" }),
  retryAgentScanBatch: (batchId: string) =>
    request<ScanBatchResponse>(`/api/scan-batches/${encodeURIComponent(batchId)}/retry`, { method: "POST" }),
  queueAgentScanBatch: (agentIds: string[]) =>
    request<ScanBatchResponse>("/api/agents/scan-batch", {
      method: "POST",
      body: JSON.stringify({ agent_ids: agentIds }),
    }),
  agentTaskStatus: (taskIds: string[]) =>
    request<{ items: AgentTaskStatus[] }>("/api/agents/scan-status", {
      method: "POST",
      body: JSON.stringify({ task_ids: taskIds }),
    }),
  cancelAgentScan: (id: string, taskId: string) =>
    request<{ cancelled: number }>(`/api/agents/${encodeURIComponent(id)}/scan/cancel?task_id=${encodeURIComponent(taskId)}`, { method: "POST" }),
  revokeAgent: (id: string) =>
    request<{ revoked: string }>(`/api/agents/${encodeURIComponent(id)}/revoke`, { method: "POST" }),
  removeAgent: (id: string) =>
    request<{ removed: string }>(`/api/agents/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // Enrollment tokens are single-use and expire, so they are minted on demand.
  mintEnrollToken: (label?: string) =>
    request<{
      enroll_token: string;
      expires_at: string;
      single_use: boolean;
      ttl_capped?: boolean;
      max_ttl_hours?: number;
      history_warning?: string;
      commands: Record<string, string>;
      oneoff_commands: Record<string, string>;
    }>("/api/agents/enroll-token", { method: "POST", body: JSON.stringify({ label: label ?? "" }) }),
  rotateEnrollToken: () =>
    request<{ enroll_token: string }>("/api/agents/enroll-token/rotate", { method: "POST" }),
  settings: () => request<Settings>("/api/settings"),
  saveSettings: (body: {
    policy?: { fail_on: string; fail_on_kev: boolean };
    offline_default?: boolean;
    release_base?: string;
    operations?: Record<string, string>;
    clear_webhook_secret?: boolean;
  }) => request<Settings>("/api/settings", { method: "PUT", body: JSON.stringify(body) }),
  feedback: (id: string, body: { verdict: Verdict; reason_code?: ReasonCode; reason_text?: string; analyst?: string }) =>
    request<FeedbackResponse>(`/api/vulnerabilities/${encodeURIComponent(id)}/feedback`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  feedbackHistory: (id: string) =>
    request<{ feedback: Feedback[]; state?: { applicability: string; verdict: Verdict; explanation: string } }>(
      `/api/vulnerabilities/${encodeURIComponent(id)}/history`,
    ),
  deleteFeedback: (id: string) =>
    request<{ deleted: string }>(`/api/vulnerabilities/${encodeURIComponent(id)}/feedback`, { method: "DELETE" }),
  improvements: (status?: string) =>
    request<{ items: Improvement[]; counts: Record<string, number>; total: number }>(
      `/api/improvements${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    ),
  improvement: (id: string) =>
    request<{ improvement: Improvement; events: ImprovementEvent[]; rules: unknown[]; active: { rule_id: string; notes: string[] } }>(
      `/api/improvements/${encodeURIComponent(id)}`,
    ),
  transitionImprovement: (id: string, body: { to: ImprovementStatus; actor?: string; note?: string }) =>
    request<{ improvement: Improvement }>(`/api/improvements/${encodeURIComponent(id)}/transition`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  evaluateImprovement: (id: string) =>
    request<{ improvement: Improvement }>(`/api/improvements/${encodeURIComponent(id)}/evaluate`, { method: "POST" }),
  quality: () => request<QualityResponse>("/api/quality"),
  feedbackExportUrl: () => "/api/feedback/export",
  ask: (question: string, host?: string) =>
    request<AskResponse>("/api/ask", { method: "POST", body: JSON.stringify({ question, host }) }),
};

// --- remediation orchestration (ownership → routing → work items) -----------

export type RemediationState =
  | "detected"
  | "validated"
  | "awaiting_ownership"
  | "assigned"
  | "awaiting_approval"
  | "scheduled"
  | "in_progress"
  | "remediation_applied"
  | "pending_verification"
  | "resolved"
  | "failed"
  | "risk_accepted"
  | "false_positive";

export interface Ownership {
  asset: string;
  team?: string;
  owner?: string;
  service?: string;
  environment?: string;
  criticality?: string;
  exposure?: string;
  contact?: string;
  mechanism?: string;
  maintenance_window?: string;
  /** Connection details for a person, not credentials: user, host override, jump host. */
  ssh_user?: string;
  ssh_port?: number;
  ssh_host?: string;
  ssh_jump?: string;
  runbook_url?: string;
  source?: string;
  status: "owned" | "triage";
  updated_at: string;
}

/** One line of the ownership inventory: an asset, its record (if any), and its work. */
/** GitLab ticket tracked by Clanker Guard. GitLab remains the source of truth for state. */
/** One durable record of who did what. */
/** One dashboard account. Password hashes never leave the server. */
export interface Account {
  username: string;
  full_name?: string;
  email?: string;
  organization?: string;
  role: "viewer" | "operator" | "admin";
  disabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface AccessMe {
  authenticated: boolean;
  username: string;
  role: "" | "viewer" | "operator" | "admin";
  permissions: { read: boolean; write: boolean; admin: boolean };
  accounts: number;
}

export interface AuditEntry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  target?: string;
  detail?: string;
  remote?: string;
}

/** Structured remediation plan: the same content the ticket body is rendered from. */
export interface RemediationCommand {
  lang: string;
  lines: string[];
}

export interface RemediationStep {
  title: string;
  detail?: string;
  commands?: RemediationCommand[];
  disruptive?: boolean;
}

export interface RemediationPlan {
  status: "verified" | "requires_review" | "no_fix" | "unsupported" | "needs_investigation";
  confidence: string;
  reason?: string;
  system: {
    hostname: string;
    asset_id: string;
    ip?: string;
    os?: string;
    os_version?: string;
    distro?: string;
    arch?: string;
    ssh_managed: boolean;
  };
  access: { host?: string; ssh_user?: string; ssh_host?: string; ssh_jump?: string; runbook?: string };
  cve: string;
  severity: string;
  package?: string;
  installed_version?: string;
  fixed_version?: string;
  advisory?: string;
  manager?: string;
  steps: RemediationStep[];
  verify?: RemediationCommand[];
  verify_note?: string;
  rollback?: RemediationCommand[];
  rollback_note?: string;
  prerequisites?: string[];
  warnings?: string[];
  disruptive: boolean;
}

export interface GitLabTicket {
  id: string;
  finding_key: string;
  asset: string;
  vulnerability_id: string;
  /** Provider-neutral identity; issue_iid/issue_url remain for compatibility. */
  provider?: "gitlab" | "github" | string;
  integration_id?: string;
  target_id?: string;
  external_id?: string;
  external_number?: number;
  external_url?: string;
  provider_state?: string;
  sync_error?: string;
  project_id: number;
  project_path?: string;
  issue_iid: number;
  issue_url: string;
  title: string;
  labels?: string;
  /** "opened" | "closed" as last read from the provider. */
  state: string;
  assignee?: string;
  created_by?: string;
  /** Plan verdict when the issue was filed (verified, requires_review, no_fix, ...). */
  remediation_status?: string;
  created_at: string;
  last_synced_at?: string;
  pending: boolean;
  note?: string;
}

export interface GitLabProject {
  id: number;
  name: string;
  path_with_namespace: string;
  web_url: string;
  issues_enabled: boolean;
}

export interface GitLabCheck {
  name: string;
  ok: boolean;
  detail?: string;
  warning?: boolean;
}

export interface GitLabVerifyResult {
  ok: boolean;
  checks: GitLabCheck[];
  version?: string;
  user?: string;
  project?: GitLabProject;
  can_create_issues: boolean;
  summary: string;
}

export interface GitLabConfig {
  provider?: string;
  enabled: boolean;
  url: string;
  project_id: number;
  repository?: string;
  labels: string[] | null;
  assignee: string;
  timeout_seconds: number;
  allow_insecure_http: boolean;
  /** The token itself is never sent to the browser: only whether one is stored. */
  token_set: boolean;
  token_source: "file" | "environment";
  ready: boolean;
  blocked: string;
  verified_at?: string | null;
  verify_ok: boolean;
  verify_note: string;
  config_file: string;
}

export interface TicketingProviderInfo {
  id: string;
  name: string;
  capabilities: Record<string, boolean>;
  ready: boolean;
  blocked?: string;
}

export type TicketingProviderId = "gitlab" | "github";

export interface TicketingUpdate {
  enabled?: boolean;
  url?: string;
  token?: string;
  clear_token?: boolean;
  project_id?: number;
  repository?: string;
  labels?: string[];
  assignee?: string;
  timeout_seconds?: number;
  allow_insecure_http?: boolean;
}

export interface AssetOwnershipRow {
  asset: string;
  team?: string;
  owner?: string;
  service?: string;
  environment?: string;
  criticality?: string;
  exposure?: string;
  contact?: string;
  mechanism?: string;
  maintenance_window?: string;
  /** Connection details for a person, not credentials: user, host override, jump host. */
  ssh_user?: string;
  ssh_port?: number;
  ssh_host?: string;
  ssh_jump?: string;
  runbook_url?: string;
  source?: string;
  /** "owned" or "triage" when a record exists; absent when nobody has decided yet. */
  status?: string;
  updated_at?: string;
  items: number;
  open: number;
  critical: number;
  overdue: number;
  /** At least one open item has no team, so a decision is needed. */
  triaged: boolean;
  /** Teams the routing currently sends this asset's work to (not an accepted owner). */
  routed_teams?: string[];
}

export interface RemediationItem {
  id: string;
  asset: string;
  finding_key: string;
  vulnerability_id: string;
  product: string;
  installed_version: string;
  ecosystem: string;
  severity: string;
  category: string;
  team?: string;
  owner?: string;
  state: RemediationState;
  priority: string;
  due_at?: string;
  fixed_version?: string;
  remediation?: string;
  evidence: string;
  report_id: string;
  notes?: string;
  verified_report_id?: string;
  accept_reason?: string;
  accepted_by?: string;
  accept_expires_at?: string;
  first_seen: string;
  last_seen: string;
  updated_at: string;
  overdue: boolean;
  evidence_scope?: string;
  applicability?: string;
  confidence?: string;
  required_build?: string;
  package_ref?: string;
  source?: string;
  kev?: boolean;
  supersedes?: string[];
  evidence_details?: Evidence[];
  action_id?: string;
  applied_at?: string;
  applied_by?: string;
  applied_note?: string;
  verification_action_id?: string;
}

export interface FixPlanCommand {
  lang: string;
  lines: string[];
}

export interface FixPlanStep {
  title: string;
  detail?: string;
  commands?: FixPlanCommand[];
  disruptive?: boolean;
}

export interface FixPlanEvidence {
  kind: string;
  source?: string;
  detail?: string;
  url?: string;
}

export interface FixPlanReference {
  label: string;
  url: string;
}

export interface FixPlanImpact {
  findings: number;
  confirmed: number;
  uncertain: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  kev: number;
  cves: string[];
  superseded_updates?: string[];
}

export interface FixPlanRestart {
  required: boolean;
  services?: string[];
  reason?: string;
  check_pending_reboot?: boolean;
}

export interface FixPlan {
  action_id: string;
  asset: string;
  product: string;
  installed_version: string;
  target_version?: string;
  target_build?: string;
  kb?: string;
  package_name?: string;
  kind: string;
  platform: string;
  manager?: string;
  status: "verified" | "requires_review" | "no_fix" | "unsupported" | "needs_investigation";
  readiness: "ready" | "needs_investigation";
  status_label: string;
  confidence: string;
  reason?: string;
  title: string;
  summary: string;
  impact: FixPlanImpact;
  restart: FixPlanRestart;
  operational_considerations: string[];
  prerequisites: string[];
  warnings: string[];
  guidance: FixPlanStep[];
  preflight: FixPlanCommand[];
  dry_run: FixPlanCommand[];
  verify: FixPlanCommand[];
  rollback: FixPlanCommand[];
  recovery_note?: string;
  disruptive: boolean;
  evidence: FixPlanEvidence[];
  references: FixPlanReference[];
  finding_ids: string[];
}

export interface FixPlanRow extends FixPlan {
  agent_id?: string;
  agent_online: boolean;
  can_rescan: boolean;
  managed_supported?: boolean;
  agent_managed_patching?: boolean;
  agent_patch_ready?: boolean;
  agent_patch_blocked_reason?: string;
  agent_patch_capability?: PatchCapability;
}

export interface FixPlanResponse {
  items: FixPlanRow[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  generated: string;
}

export interface FixVerifySummary {
  cards: { id: string; label: string; count: number; actions: number; hint: string }[];
  totals: {
    waiting_for_verification: number;
    verified_recently: number;
    verified_window_days: number;
    accepted_risk: number;
    resolved: number;
    false_positive: number;
    actions_waiting: number;
  };
  generated: string;
  automation: { enabled: boolean; reason: string };
}

export interface FixVerifyAction {
  id: string;
  asset: string;
  product: string;
  kind: string;
  target_version?: string;
  target_build?: string;
  kb?: string;
  package_name?: string;
  action_label?: string;
  plan_json?: string;
  restart_required: boolean;
  state: string;
  baseline_report_id?: string;
  applied_by?: string;
  applied_at?: string;
  notes?: string;
  created_at: string;
  updated_at: string;
  counts: {
    total: number;
    pending: number;
    verified: number;
    still_present: number;
    inconclusive: number;
  };
}

export interface FixActionItem {
  item: RemediationItem;
  outcome: "open" | "pending" | "verified" | "still_present" | "inconclusive";
  reason?: string;
  baseline_report_id?: string;
  outcome_report_id?: string;
  outcome_at?: string;
}

export interface FixActionDetail {
  action: FixVerifyAction | null;
  plan: FixPlan;
  items: FixActionItem[];
  agent_id?: string;
  can_rescan: boolean;
  agent_online?: boolean;
}

export interface VerificationReceipt {
  id: string;
  action_id?: string;
  attempt_id?: string;
  verification_task_id?: string;
  verification_task_attempt?: number;
  verification_sequence?: number;
  boot_id?: string;
  item_id?: string;
  asset: string;
  vulnerability_id: string;
  product?: string;
  action_label?: string;
  outcome: "verified" | "still_present" | "inconclusive" | "rolled_back";
  reason?: string;
  evidence_scope?: string;
  reporting_report_id?: string;
  baseline_report_id?: string;
  verification_report_id: string;
  verification_report_finished?: string;
  finding_first_seen?: string;
  finding_last_seen?: string;
  verified_at: string;
  source: string;
  actor?: string;
  created_at: string;
}

export interface ProofMetrics {
  since: string;
  generated_at: string;
  outcome_counts: Record<string, number>;
  targeted_findings: number;
  verified_findings: number;
  still_present_findings: number;
  inconclusive_findings: number;
  verification_rate: number;
  actions_applied: number;
  actions_verified: number;
  actions_partially_verified: number;
  actions_still_open: number;
  actions_failed: number;
  actions_canceled: number;
  failed_operation_ids?: string[];
  requires_reboot_assets?: string[];
  requires_action_assets?: string[];
  findings_remaining: number;
  pending_verification: number;
  reopened_findings: number;
  reopened_details?: string[];
  systems_requiring_reboot: number;
  systems_requiring_action: number;
  median_time_to_verify_hours: number;
  resolved_total: number;
  accepted_risk_total: number;
  false_positive_total: number;
}

export interface FixVerifyVerification {
  actions: FixVerifyAction[];
  pending_items: RemediationItem[];
  receipts: VerificationReceipt[];
  totals: FixVerifySummary["totals"];
  proof: ProofMetrics;
  generated: string;
}


export interface DeploymentPreviewRequest {
  update_ids?: string[];
  update_filter?: Record<string, string | number | boolean | undefined>;
  update_exclude_ids?: string[];
  endpoint_ids?: string[];
  endpoint_filter?: Record<string, string | number | boolean | undefined>;
  group_ids?: string[];
  exclude_group_ids?: string[];
  endpoint_exclude_ids?: string[];
  update_snapshot_version?: string;
  endpoint_snapshot_version?: string;
  window_start?: string;
  window_end?: string;
  scheduled_for?: string;
  reboot_policy?: string;
  max_concurrency?: number;
  canary_count?: number;
  stop_on_failure?: boolean;
  name?: string;
  expires_in_minutes?: number;
}

export interface DeploymentSchedule {
  name: string;
  window_start: string;
  window_end: string;
  scheduled_for?: string;
  reboot_policy: string;
  max_concurrency: number;
  canary_count: number;
  stop_on_failure: boolean;
  timezone?: string;
}

export interface DeploymentUpdate {
  catalog_id: string;
  identity_key: string;
  update_id: string;
  revision?: string;
  provider: string;
  platform: string;
  source?: string;
  title?: string;
  vendor?: string;
  severity: string;
  package_name?: string;
  architecture?: string;
  kb?: string;
  kbs?: string[];
  product?: string;
  build?: string;
  application_id?: string;
  application_channel?: string;
  target_version?: string;
  target_build?: string;
  classifications?: string[];
  cves?: string[];
  supersedes?: string[];
  superseded_by?: string[];
  release_date?: string;
  deployable: boolean;
  expected_restart?: boolean;
}

export interface DeploymentEndpoint {
  id: string;
  host: string;
  agent_id?: string;
  type: string;
  lifecycle: string;
  connectivity: string;
  os?: string;
  os_version?: string;
  os_family?: string;
  arch?: string;
  managed_patching: boolean;
  capabilities?: string[];
  patch_status: string;
  reboot_pending: boolean;
  reboot_pending_reasons?: string[];
  capability_ready: boolean;
  capability_reason?: string;
  patch_capability_digest?: string;
  updates: {
    endpoint_id?: string;
    host?: string;
    status: string;
    freshness?: string;
    reported: boolean;
    stale: boolean;
    observed_at?: string;
  };
}

export interface DeploymentDisposition {
  state: string;
  raw_state?: string;
  scope_type?: string;
  scope_value?: string;
  reason?: string;
  actor?: string;
  version?: number;
  review_at?: string;
  expires_at?: string;
  updated_at?: string;
  expired?: boolean;
  expired_reason?: string;
}

export interface DeploymentTarget {
  target_key: string;
  catalog_id: string;
  identity_key: string;
  endpoint_id: string;
  agent_id?: string;
  host: string;
  update_id: string;
  revision?: string;
  provider: string;
  platform: string;
  manager: string;
  kind: string;
  package_name?: string;
  product?: string;
  application_id?: string;
  application_channel?: string;
  package_architecture?: string;
  kb?: string;
  kbs?: string[];
  installed_version: string;
  offered_version?: string;
  target_version?: string;
  target_build?: string;
  title?: string;
  vendor?: string;
  severity: string;
  source?: string;
  classifications?: string[];
  cves?: string[];
  source_status: string;
  observed_at: string;
  snapshot_observed_at: string;
  disposition: DeploymentDisposition;
  restart_required: boolean;
  reboot_pending: boolean;
  restart_impact: string;
  action_id: string;
  action_key?: string;
  plan_status: string;
  plan_readiness: string;
  plan_reason?: string;
  plan_summary?: string;
  warnings?: string[];
  dependency_warnings?: string[];
  removal_warnings?: string[];
  batch: number;
  canary: boolean;
}

export interface DeploymentExclusion {
  scope: "endpoint" | "target" | string;
  update_id?: string;
  catalog_id?: string;
  identity_key?: string;
  endpoint_id?: string;
  host?: string;
  reason: string;
  detail?: string;
  source_status?: string;
  state?: string;
  disposition_state?: string;
  lifecycle?: string;
}

export interface DeploymentCanaries {
  requested: number;
  resolved: number;
  shortfall?: string;
  endpoint_ids: string[];
  hosts: string[];
}

export interface DeploymentBatch {
  batch: number;
  canary: boolean;
  endpoint_ids: string[];
  hosts: string[];
  target_keys: string[];
}

export interface DeploymentGroupRef {
  id: string;
  name: string;
  mode: string;
  revision: number;
  builtin?: boolean;
  archived?: boolean;
  member_count: number;
}

export interface DeploymentPreviewScope {
  update_mode: string;
  update_ids?: string[];
  update_filter?: Record<string, string | number | boolean | undefined>;
  update_exclude_ids?: string[];
  endpoint_mode: string;
  endpoint_ids?: string[];
  endpoint_filter?: Record<string, string | number | boolean | undefined>;
  group_ids?: string[];
  exclude_group_ids?: string[];
  group_refs?: DeploymentGroupRef[];
  exclude_group_refs?: DeploymentGroupRef[];
  endpoint_exclude_ids?: string[];
  selected_update_ids: string[];
  selected_endpoint_ids: string[];
  selection_version: string;
  update_snapshot_version: string;
  endpoint_snapshot_version: string;
}

export interface DeploymentPreviewSummary {
  selected_endpoints: number;
  selected_updates: number;
  eligible_endpoints: number;
  excluded_endpoints: number;
  eligible_updates: number;
  ineligible_updates: number;
  eligible_targets: number;
  excluded_targets: number;
  endpoint_exclusions: number;
  target_exclusions: number;
  restart_required_targets: number;
  cve_linked_targets: number;
  no_cve_targets: number;
  warned_targets: number;
  exclusions_by_reason: Record<string, number>;
}

export interface DeploymentPreviewManifest {
  version: number;
  id: string;
  digest: string;
  created_at: string;
  expires_at: string;
  requester: string;
  requester_role: string;
  policy_revision: string;
  scope: DeploymentPreviewScope;
  schedule: DeploymentSchedule;
  selected_updates: DeploymentUpdate[];
  selected_endpoints: DeploymentEndpoint[];
  targets: DeploymentTarget[];
  exclusions: DeploymentExclusion[];
  canaries: DeploymentCanaries;
  batches: DeploymentBatch[];
  summary: DeploymentPreviewSummary;
  warnings?: string[];
  notice: string;
}

export interface DeploymentPreviewResponse {
  preview_id: string;
  manifest: DeploymentPreviewManifest;
  manifest_digest: string;
  manifest_json: string;
  state?: string;
  expires_at: string;
  expired: boolean;
  confirmable: boolean;
  blockers: string[];
  blocker_reasons?: Record<string, string>;
  notice: string;
  deployment_id?: string;
  campaign_id?: string;
  operation_ids?: string[];
  confirmed_at?: string;
  confirmed_by?: string;
}

export interface DeploymentConfirmRequest {
  preview_id?: string;
  manifest_digest: string;
  window_start: string;
  window_end: string;
  scheduled_for?: string;
  reboot_policy?: string;
}

export interface DeploymentConfirmResponse {
  preview_id: string;
  manifest_digest: string;
  deployment_id: string;
  campaign_id: string;
  campaign_state: string;
  operation_ids: string[];
  confirmed: boolean;
  idempotent: boolean;
  confirmed_by: string;
  confirmed_at: string;
  window_start: string;
  window_end: string;
  scheduled_for?: string;
  reboot_policy: string;
  canary_count: number;
  canary_shortfall?: string;
  notice: string;
}

export interface DeploymentTargetFieldChange {
  field: string;
  before: unknown;
  after: unknown;
}

export interface DeploymentTargetChange {
  target_key: string;
  endpoint_id: string;
  catalog_id: string;
  update_id: string;
  fields: DeploymentTargetFieldChange[];
}

export interface DeploymentTargetDelta {
  target_key: string;
  endpoint_id: string;
  catalog_id: string;
  update_id: string;
  host?: string;
  action_id?: string;
}

export interface DeploymentPreviewDiff {
  changed: boolean;
  requires_fresh_preview: boolean;
  changes: string[];
  scope_changed: boolean;
  requester_changed: boolean;
  policy_revision_changed: boolean;
  schedule_changed: boolean;
  snapshot_changed: boolean;
  requester_before?: string;
  requester_after?: string;
  policy_revision_before?: string;
  policy_revision_after?: string;
  endpoint_snapshot_before?: string;
  endpoint_snapshot_after?: string;
  update_snapshot_before?: string;
  update_snapshot_after?: string;
  selected_endpoints_added?: string[];
  selected_endpoints_removed?: string[];
  selected_updates_added?: string[];
  selected_updates_removed?: string[];
  targets_added?: DeploymentTargetDelta[];
  targets_removed?: DeploymentTargetDelta[];
  targets_changed?: DeploymentTargetChange[];
  exclusions_added?: DeploymentExclusion[];
  exclusions_removed?: DeploymentExclusion[];
  schedule_before?: DeploymentSchedule;
  schedule_after?: DeploymentSchedule;
  canaries_before?: DeploymentCanaries;
  canaries_after?: DeploymentCanaries;
  group_refs_changed?: boolean;
  group_refs_before?: DeploymentGroupRef[];
  group_refs_after?: DeploymentGroupRef[];
  exclude_group_refs_before?: DeploymentGroupRef[];
  exclude_group_refs_after?: DeploymentGroupRef[];
}

export interface DeploymentConflictResponse {
  error?: string;
  code?: string;
  preview_id?: string;
  manifest_digest?: string;
  reason?: string;
  expires_at?: string;
  requires_fresh_preview?: boolean;
  diff?: DeploymentPreviewDiff;
  existing_deployment_id?: string;
  existing_campaign_id?: string;
}

export interface PatchPolicyUpdateRule {
  categories?: string[];
  providers?: string[];
  platforms?: string[];
  vendors?: string[];
  classifications?: string[];
  severities?: string[];
  kev_only?: boolean;
  require_security_or_cve?: boolean;
  require_known_cve?: boolean;
  exclude_update_ids?: string[];
  exclude_packages?: string[];
}

export interface PatchPolicyRecurrence {
  frequency: "daily" | "weekly" | "monthly" | string;
  interval?: number;
  weekdays?: number[];
  day_of_month?: number;
  time_of_day: string;
  timezone: string;
  start_date?: string;
}

export interface PatchPolicyBlackout {
  name: string;
  start_date?: string;
  end_date?: string;
  weekdays?: number[];
  start_time?: string;
  end_time?: string;
  timezone?: string;
}

export interface PatchPolicyConfig {
  group_ids: string[];
  exclude_group_ids?: string[];
  update: PatchPolicyUpdateRule;
  release_delay_hours: number;
  allowed_dispositions?: string[];
  supported_targets: string[];
  approval_mode: "manual" | "auto" | string;
  recurrence: PatchPolicyRecurrence;
  blackouts?: PatchPolicyBlackout[];
  site_calendar?: string;
  notifications?: string[];
  maintenance_window_minutes: number;
  missed_window_cutoff_minutes: number;
  offline_retry_minutes: number;
  offline_retry_attempts: number;
  max_concurrency: number;
  canary_count: number;
  stop_on_failure: boolean;
  reboot_policy: string;
  expires_at?: string;
  rings?: PatchPolicyRingStage[];
}

export interface PatchPolicyRingStage {
  name: string;
  group_ids: string[];
  wait_after_minutes: number;
  min_verified: number;
  min_success_rate: number;
  require_no_failures?: boolean;
  require_no_unknown?: boolean;
}

export interface PatchRolloutCounts {
  verified: number; failed: number; pending_reboot: number; noop: number; inconclusive: number;
  offline: number; unknown: number; denominator: number;
}

export interface PatchRolloutUpdateStage {
  stage: number;
  status: string;
  campaign_id?: string;
  operation_ids?: string[];
  opened_at?: string;
  promoted_at?: string;
  wait_until?: string;
  hold_reasons?: string[];
  counts: PatchRolloutCounts;
  success_rate?: number;
  next_action?: string;
}

export interface PatchRolloutUpdate {
  key: string;
  catalog_id: string;
  revision: string;
  update_id: string;
  current_stage: number;
  completed: boolean;
  paused: boolean;
  pause_reason?: string;
  paused_by?: string;
  paused_at?: string;
  resumed_by?: string;
  resumed_at?: string;
  states: PatchRolloutUpdateStage[];
  hold_reasons?: string[];
}

export interface PatchRolloutStage {
  stage: number;
  name: string;
  group_ids: string[];
  assigned_endpoints: number;
  update_count: number;
  status: string;
  campaign_ids?: string[];
  criteria: PatchPolicyRingStage;
  wait_until?: string;
  hold_reasons?: string[];
  next_action: string;
  counts: PatchRolloutCounts;
  success_rate?: number;
}

export interface PatchRolloutView {
  id: string;
  policy_id: string;
  policy_name: string;
  policy_revision: number;
  approved_revision: number;
  state: string;
  reason?: string;
  occurrence_at: string;
  window_start: string;
  window_end: string;
  manifest_id: string;
  manifest_digest: string;
  frozen_at: string;
  paused: boolean;
  pause_reason?: string;
  paused_by?: string;
  paused_at?: string;
  stages: PatchRolloutStage[];
  updates: PatchRolloutUpdate[];
  next_action: string;
  selected_endpoints: number;
  selected_updates: number;
}

export interface PatchPolicyTemplate {
  key: string;
  name: string;
  description: string;
  config: PatchPolicyConfig;
}

export interface PatchPolicyRevision {
  policy_id: string;
  revision: number;
  name: string;
  description: string;
  state: string;
  approved_revision: number;
  config: PatchPolicyConfig;
  actor: string;
  created_at: string;
}

export interface PatchPolicyOccurrence {
  id: string;
  policy_id: string;
  policy_name?: string;
  policy_revision: number;
  approved_revision: number;
  occurrence_at: string;
  attempt: number;
  state: string;
  reason?: string;
  blockers?: string[];
  window_start: string;
  window_end: string;
  manifest_id?: string;
  manifest_digest?: string;
  preview_id?: string;
  campaign_id?: string;
  operation_ids?: string[];
  selected_update_ids?: string[];
  selected_endpoint_ids?: string[];
  exclusions_by_reason?: Record<string, number>;
  retry_until?: string;
  retry_endpoint_ids?: string[];
  created_at: string;
  updated_at: string;
}

export interface PatchPolicyOccurrencePreview {
  occurrence_at: string;
  local_start: string;
  local_end: string;
  utc_start: string;
  utc_end: string;
  timezone: string;
  window_minutes: number;
  blackout: boolean;
  blackout_reasons?: string[];
  nonexistent_time_adjusted?: boolean;
}

export interface PatchPolicyDefinition {
  id: string;
  name: string;
  description: string;
  state: string;
  revision: number;
  approved_revision: number;
  approved_by?: string;
  approved_at?: string;
  paused_by?: string;
  paused_at?: string;
  archived_by?: string;
  archived_at?: string;
  template_key?: string;
  config: PatchPolicyConfig;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
  last_evaluated_at?: string;
  expired?: boolean;
  next_run?: string;
  next_run_local?: string;
  next_run_utc?: string;
  next_run_active?: boolean;
  next_dispatchable_at?: string;
  auto_approval_ready?: boolean;
  auto_approval_missing_targets?: string[];
  auto_approval_blocker?: string;
  last_run?: PatchPolicyOccurrence;
  planned_occurrences?: PatchPolicyOccurrencePreview[];
}

export interface PatchPolicyDetail extends PatchPolicyDefinition {
  revisions: PatchPolicyRevision[];
  occurrences: PatchPolicyOccurrence[];
}

export interface PatchPolicyListResponse {
  items: PatchPolicyDefinition[];
  total: number;
  templates: PatchPolicyTemplate[];
  verified_platforms: string[];
  auto_approval_verification_note: string;
  notice: string;
  generated_at: string;
}

export interface PatchPolicyPreviewResponse {
  config: PatchPolicyConfig;
  after: string;
  occurrences: PatchPolicyOccurrencePreview[];
  next_dispatchable_at?: string;
  dst_handling: string;
  blackout_policy: string;
  timezone: string;
  duration_policy: string;
  notifications: string[];
  notice: string;
}

export interface PatchPolicyInput {
  name?: string;
  description?: string;
  template_key?: string;
  config?: PatchPolicyConfig;
  expected_revision?: number;
}

export interface PatchPolicy {
  window_start_utc: string;
  window_minutes: number;
  max_concurrency: number;
  canary_count: number;
  reboot_policy: string;
}

export interface PatchStatus {
  enabled: boolean;
  reason: string;
  max_concurrency: number;
  participating_endpoints: number;
  opted_in_endpoints?: number;
  blocked_endpoints?: Record<string, number>;
  supported_kinds: string[];
  policy?: PatchPolicy;
}

export interface PatchResult {
  status: string;
  healthy: boolean;
  stage?: string;
  started_at?: string;
  boot_id?: string;
  note?: string;
  before_version?: string;
  after_version?: string;
  before_build?: string;
  after_build?: string;
  restart_pending?: boolean;
  window_overrun?: boolean;
  already_applied?: boolean;
  rollback_attempted?: boolean;
  rollback_succeeded?: boolean;
  output?: string;
  completed_at?: string;
}

export interface PatchOperationListResponse {
  items: PatchOperation[];
  total: number;
  state_counts?: Record<string, number>;
  active?: number;
  endpoints?: number;
  next_cursor?: string;
  limit?: number;
}

export interface PatchCampaignListResponse {
  items: PatchCampaign[];
  total: number;
  state_counts?: Record<string, number>;
  scope_counts?: Record<string, number>;
  next_cursor?: string;
  limit?: number;
}

export interface PatchCampaignDetail {
  campaign: PatchCampaign;
}

export interface PatchAttempt {
  id: string;
  operation_id: string;
  attempt_no: number;
  action_id?: string;
  action_label?: string;
  asset: string;
  agent_id: string;
  platform: string;
  kind: string;
  manager: string;
  package_name?: string;
  installed_version?: string;
  target_version?: string;
  target_build?: string;
  kb?: string;
  previous_version?: string;
  restart_required: boolean;
  allow_reboot: boolean;
  approved_by?: string;
  approved_at?: string;
  window_start?: string;
  window_end?: string;
  scheduled_for?: string;
  reboot_policy: string;
  state: string;
  task_id?: string;
  task_attempt?: number;
  scan_task_id?: string;
  result?: PatchResult;
  before_version?: string;
  after_version?: string;
  before_build?: string;
  after_build?: string;
  already_applied?: boolean;
  restart_pending?: boolean;
  window_overrun?: boolean;
  installer_started_at?: string;
  installer_finished_at?: string;
  result_phase?: string;
  change_outcome?: "changed" | "noop" | "uncertain" | string;
  boot_required?: boolean;
  boot_marker?: string;
  outcome_at?: string;
  original_attempt_id?: string;
  legacy?: boolean;
  legacy_ambiguous?: boolean;
  note?: string;
  created_at: string;
  updated_at: string;
}

export interface PatchOperation {
  id: string;
  attempt_id?: string;
  attempt_no?: number;
  action_id?: string;
  action_label?: string;
  asset: string;
  agent_id: string;
  platform: string;
  kind: string;
  manager: string;
  package_name?: string;
  installed_version?: string;
  target_version?: string;
  target_build?: string;
  kb?: string;
  previous_version?: string;
  restart_required: boolean;
  allow_reboot: boolean;
  state: string;
  requested_by?: string;
  requested_at: string;
  approved_by?: string;
  approved_at?: string;
  window_start?: string;
  window_end?: string;
  scheduled_for?: string;
  reboot_policy: string;
  campaign_id?: string;
  task_id?: string;
  scan_task_id?: string;
  attempts: number;
  note?: string;
  item_ids?: string[];
  result?: PatchResult;
  original_operation_id?: string;
  created_at: string;
  updated_at: string;
}

export interface PatchCampaign {
  id: string;
  name: string;
  state: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
  window_start: string;
  window_end: string;
  scheduled_for?: string;
  max_concurrency: number;
  canary_count: number;
  reboot_policy: string;
  stop_on_failure: boolean;
  note?: string;
  items?: { operation_id: string; batch: number; position: number }[];
  canary_endpoints?: string[];
  canary_endpoint_ids?: string[];
  canary_actions?: number;
  canary_reboot_impact?: number;
  total_endpoints?: number;
  total_operations?: number;
  active_operations?: number;
  pending_operations?: number;
  running_operations?: number;
  verified_operations?: number;
  failed_operations?: number;
  reboot_required_operations?: number;
  needs_reconciliation_operations?: number;
  next_event_at?: string;
}

export interface PatchApprovalInput {
  window_start: string;
  window_end: string;
  scheduled_for?: string;
  reboot_policy?: string;
  reason?: string;
}

export interface FixVerifyExceptions {
  items: (RemediationItem & { overdue: boolean; accept_expired: boolean; accept_ends_soon: boolean })[];
  false_positives: (RemediationItem & { overdue: boolean })[];
  total: number;
  accepted_risk: number;
  false_positive: number;
  generated: string;
}

/** One remediation unit: the findings on an asset that a single change closes. */
export interface RemediationGroup {
  key: string;
  asset: string;
  product: string;
  fixed_version?: string;
  team?: string;
  owner?: string;
  severity: string;
  priority: string;
  due_at?: string;
  items: number;
  critical: number;
  overdue: number;
  advisories: string[];
  item_ids: string[];
}

export interface ProcessMetrics {
  generated: string;
  open: number;
  overdue: number;
  unassigned: number;
  acceptances_due: number;
  age_buckets: { label: string; count: number }[];
  time_to_fix: { severity: string; resolved: number; median_days: number; p90_days: number }[];
  reopened: number;
  verified: number;
  units: number;
  findings: number;
}

export interface RemediationSummary {
  summary: {
    total: number;
    open: number;
    unassigned: number;
    overdue: number;
    triage_assets: number;
    resolved: number;
    by_state: Record<string, number>;
    by_team: Record<string, number>;
    by_priority: Record<string, number>;
    automation_eligible: number;
  };
  teams: string[];
  generated: string;
  automation: { enabled: boolean; reason: string };
}

// ---------------------------------------------------------------- AI & automation ---

export interface AIProvider {
  id: string;
  label: string;
  auth: string;
  implemented: boolean;
  needs_endpoint: boolean;
  needs_api_version: boolean;
  needs_deployment: boolean;
  default_model?: string;
  key_hint?: string;
  docs_url?: string;
  notes?: string;
}

export interface AIModel {
  id: string;
  name: string;
  provider: string;
  context_window?: number;
  supports_tools?: boolean;
  supports_json?: boolean;
  pricing_hint?: string;
  /** Present only when the provider advertises configurable reasoning levels. */
  reasoning_effort?: { supported_levels: string[]; default_level?: string };
  status: "production" | "preview" | "retired" | "inaccessible" | string;
  details?: string;
}

export interface AISettings {
  provider: string;
  model: string;
  reasoning_effort?: string;
  endpoint?: string;
  api_version?: string;
  allow_preview: boolean;
  last_test_ok?: boolean;
  last_test_detail?: string;
  last_test_at?: string;
  updated_at?: string;
}

export interface AICredential {
  provider: string;
  configured: boolean;
  mask?: string;
  updated_at?: string;
  source?: string;
}

export interface AICatalog {
  models: AIModel[];
  stale: boolean;
  fetched_at?: string;
  warning?: string;
  total?: number;
}

export interface AIState {
  providers: AIProvider[];
  settings: AISettings;
  credential: AICredential;
  catalog: AICatalog;
  store_dir: string;
}

export type AutomationMode = "manual" | "assisted" | "auto";

export interface AutomationConfig {
  mode: AutomationMode;
  min_severity: string;
  max_per_run: number;
  labels?: string[];
  assignee?: string;
  reopen_closed: boolean;
  auto_sync: boolean;
  use_ai: boolean;
  project_id?: number;
  updated_at?: string;
}

export interface IssueCommand {
  shell: string;
  text: string;
  privileges: string;
  validation: string;
  risk?: string;
}

export interface IssueDraft {
  title: string;
  summary: string;
  asset: string;
  cve: string;
  severity: string;
  evidence: string[];
  remediation: string[];
  commands: IssueCommand[];
  references: string[];
  labels: string[];
  assignee?: string;
  requires_review: boolean;
  review_reasons?: string[];
  generator: string;
  provider?: string;
  model?: string;
  generated_at: string;
}

export interface AutomationResult {
  finding_key: string;
  cve: string;
  asset: string;
  product: string;
  severity: string;
  action: "created" | "proposed" | "needs_review" | "duplicate" | "failed" | "unavailable" | "preview";
  reason?: string;
  issue_iid?: number;
  issue_url?: string;
  title?: string;
  body?: string;
  draft?: IssueDraft;
}

export interface AutomationAuditEntry {
  at: string;
  action: string;
  mode: string;
  finding_key?: string;
  cve?: string;
  asset?: string;
  product?: string;
  severity?: string;
  generator?: string;
  provider?: string;
  model?: string;
  issue_iid?: number;
  issue_url?: string;
  reason?: string;
  actor?: string;
}
