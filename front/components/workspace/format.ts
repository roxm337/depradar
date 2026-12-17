import type { ApiToken, Connector, Finding, Inventory, Project, Scan } from "@/lib/api";

export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const;
export type Severity = (typeof SEVERITIES)[number];

export function severityOf(value: string): Severity {
  const normalized = value.toLowerCase();
  return (SEVERITIES as readonly string[]).includes(normalized) ? (normalized as Severity) : "unknown";
}

export const severityRank = (value: string) => SEVERITIES.length - SEVERITIES.indexOf(severityOf(value));

// Priority: severity, then known exploitation, then exploit probability, then recency.
export function byPriority(a: Finding, b: Finding) {
  return severityRank(b.severity) - severityRank(a.severity)
    || Number(b.kev_known) - Number(a.kev_known)
    || (b.epss_score ?? -1) - (a.epss_score ?? -1)
    || Date.parse(b.first_seen_at) - Date.parse(a.first_seen_at);
}

export function countBySeverity(findings: Finding[]) {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const finding of findings) counts[severityOf(finding.severity)] += 1;
  return counts;
}

export function relativeTime(now: number, value: string | null | undefined) {
  if (!value || !now) return "—";
  const diff = now - Date.parse(value);
  // The clock ticks every 30 s, so fresh server timestamps can sit slightly ahead of it.
  if (Math.abs(diff) < 60_000) return "just now";
  const seconds = Math.abs(diff) / 1000;
  const label = seconds < 3600 ? `${Math.floor(seconds / 60)}m` : seconds < 86_400 ? `${Math.floor(seconds / 3600)}h` : `${Math.floor(seconds / 86_400)}d`;
  return diff < 0 ? `in ${label}` : `${label} ago`;
}

export function shortDate(value: string | null | undefined) {
  if (!value) return "—";
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric" }).format(new Date(value));
}

export function dateTime(value: string | null | undefined) {
  if (!value) return "—";
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }).format(new Date(value));
}

export function monogram(name: string) {
  const parts = name.split(/[\s/._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? parts[0]?.[1] ?? "")).toUpperCase();
}

export function cadence(hours: number) {
  if (hours === 1) return "hourly";
  if (hours === 24) return "daily";
  if (hours === 168) return "weekly";
  return hours % 24 === 0 ? `every ${hours / 24} days` : `every ${hours}h`;
}

export function accessLabel(scopes: string[]) {
  const sorted = (values: readonly string[]) => [...values].sort().join(" ");
  const preset = [...Object.values(tokenPresets), ...Object.values(assistantPresets)].find((value) => sorted(value.scopes) === sorted(scopes));
  if (preset) return preset.label;
  // An assistant preset plus allowed changes reads as the preset and how many changes it may make.
  const actions = assistantActions.filter((action) => scopes.includes(action.scope)).map((action) => action.scope as string);
  const base = Object.values(assistantPresets).find((value) => actions.length && sorted(value.scopes) === sorted(scopes.filter((scope) => !actions.includes(scope))));
  if (base) return `${base.label} + ${actions.length} change${actions.length === 1 ? "" : "s"}`;
  return `${scopes.length} custom scope${scopes.length === 1 ? "" : "s"}`;
}

export function primaryAdvisory(ids: string[]) {
  return ids.find((id) => id.startsWith("GHSA-")) ?? ids.find((id) => id.startsWith("CVE-")) ?? ids[0] ?? "—";
}

export function latestScan(scans: Scan[], projectId: string) {
  return scans.find((scan) => scan.project_id === projectId);
}

const newestFirst = (a: { created_at: string; id: string }, b: { created_at: string; id: string }) =>
  Date.parse(b.created_at) - Date.parse(a.created_at) || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0);

/** The newest snapshot of each manifest path, retired or not, newest first. */
function newestPerTarget(inventories: Inventory[], projectId: string) {
  const current = new Map<string, Inventory>();
  for (const row of inventories.filter((inventory) => inventory.project_id === projectId).sort(newestFirst)) {
    if (!current.has(row.target_path)) current.set(row.target_path, row);
  }
  return [...current.values()];
}

/**
 * The current monitored snapshot of each manifest path, newest first. A path whose newest
 * snapshot is retired is no longer monitored; uploading it again makes a newer, active snapshot.
 */
export function latestPerTarget(inventories: Inventory[], projectId: string) {
  return newestPerTarget(inventories, projectId).filter((row) => !row.retired_at);
}

/** Manifests the owner retired, as their newest (retired) snapshot. */
export function retiredTargets(inventories: Inventory[], projectId: string) {
  return newestPerTarget(inventories, projectId).filter((row) => row.retired_at);
}

/** The path the API stores a manifest under: forward slashes, no repeated or trailing ones. */
export function manifestPath(value: string) {
  return value.trim().replace(/\\/g, "/").replace(/\/{2,}/g, "/").replace(/\/+$/, "");
}

/** The monitored manifest an upload to this path would replace, if any. */
export function replacedManifest(inventories: Inventory[], projectId: string, targetPath: string) {
  const path = manifestPath(targetPath);
  return path ? latestPerTarget(inventories, projectId).find((row) => row.target_path === path) : undefined;
}

/** Open findings of one manifest, and how many of them are critical or high. */
export function manifestExposure(findings: Finding[], projectId: string, targetPath: string) {
  const open = findings.filter((finding) => finding.project_id === projectId && finding.target_path === targetPath && finding.status === "open");
  const urgent = open.filter((finding) => ["critical", "high"].includes(severityOf(finding.severity))).length;
  return { open: open.length, urgent };
}

export type CoverageState = "none" | "unknown" | "unscanned" | "pending" | "incomplete" | "verified";
export type Coverage = { state: CoverageState; manifests: Inventory[]; verified: number; latest: Scan | undefined };

/**
 * Whether the latest monitor scan of every current manifest finished with complete coverage.
 * CI check scans never describe monitored state, and an empty finding list alone proves nothing.
 */
export function projectCoverage(projectId: string, inventories: Inventory[], scans: Scan[]): Coverage {
  const manifests = latestPerTarget(inventories, projectId);
  const monitorScans = scans.filter((scan) => scan.project_id === projectId && scan.mode !== "check" && scan.status !== "superseded").sort(newestFirst);
  const latest = monitorScans[0];
  // Scans without any snapshot mean the inventory list is unavailable; retired-only means none.
  const retired = retiredTargets(inventories, projectId).length > 0;
  if (!manifests.length) return { state: monitorScans.length && !retired ? "unknown" : "none", manifests, verified: 0, latest };
  const states = manifests.map((manifest) => {
    const scan = monitorScans.find((row) => row.inventory_id === manifest.id);
    if (!scan) return "unscanned";
    if (scan.status === "queued" || scan.status === "running") return "pending";
    return scan.status === "succeeded" && scan.complete ? "verified" : "incomplete";
  });
  const verified = states.filter((state) => state === "verified").length;
  const state = (["incomplete", "unscanned", "pending"] as const).find((value) => states.includes(value)) ?? "verified";
  return { state, manifests, verified, latest };
}

/** Workspace-wide coverage: verified only when every project with manifests is verified. */
export function workspaceCoverage(projects: Project[], inventories: Inventory[], scans: Scan[]): CoverageState {
  const states = projects.map((project) => projectCoverage(project.id, inventories, scans).state);
  if (!states.length || states.every((state) => state === "none")) return "none";
  return (["incomplete", "unknown", "unscanned", "pending"] as const).find((value) => states.includes(value)) ?? (states.includes("none") ? "unscanned" : "verified");
}

export const coverageLabel: Record<CoverageState, string> = {
  none: "No manifests",
  unknown: "Coverage unknown",
  unscanned: "Not scanned yet",
  pending: "Scan in progress",
  incomplete: "Incomplete coverage",
  verified: "Clear",
};

export function scanTone(scan: Scan | undefined) {
  if (!scan) return "";
  if (scan.status === "failed") return "dot-bad";
  if (scan.status === "queued" || scan.status === "running") return "dot-warn dot-live";
  if (scan.status === "partial" || !scan.complete) return "dot-warn";
  return "dot-ok";
}

export function scanLabel(scan: Scan) {
  if (scan.status === "succeeded" && !scan.complete) return "Completed with coverage gaps";
  const labels: Record<string, string> = { queued: "Queued", running: "Scanning", succeeded: "Completed", partial: "Partial coverage", failed: "Failed", superseded: "Replaced by a newer scan" };
  return labels[scan.status] ?? scan.status;
}

export function projectName(projects: Project[], id: string | null) {
  return projects.find((project) => project.id === id)?.name ?? (id ? "Removed project" : "All projects");
}

export const inventoryFiles = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "composer.lock", "poetry.lock", "uv.lock", "pylock.toml", "Pipfile.lock", "requirements.txt", "Gemfile.lock", "Cargo.lock", "go.mod", "pubspec.lock"];

export const formatGroups = [
  { label: "npm, pnpm, Yarn, Bun", files: "package-lock.json · pnpm-lock.yaml · yarn.lock · bun.lock" },
  { label: "PHP · Composer", files: "composer.lock" },
  { label: "Python", files: "poetry.lock · uv.lock · pylock.toml · Pipfile.lock · requirements*.txt" },
  { label: "Ruby · Rust · Go", files: "Gemfile.lock · Cargo.lock · go.mod" },
  { label: "Dart · Flutter", files: "pubspec.lock" },
  { label: "SBOM", files: "CycloneDX JSON 1.4–1.7 · bom.json · *.cdx.json" },
];

export function supportedInventory(name: string) {
  return inventoryFiles.includes(name) || /^requirements[\w.-]{0,100}\.txt$/.test(name) || name === "bom.json" || name.endsWith(".cdx.json");
}

export function inventoryKind(name: string) {
  if (name.endsWith(".cdx.json") || name === "bom.json") return "CycloneDX SBOM";
  if (/^requirements/.test(name)) return "pip requirements";
  const kinds: Record<string, string> = { "package-lock.json": "npm", "pnpm-lock.yaml": "pnpm", "yarn.lock": "Yarn", "bun.lock": "Bun", "composer.lock": "Composer", "poetry.lock": "Poetry", "uv.lock": "uv", "pylock.toml": "pylock", "Pipfile.lock": "Pipenv", "Gemfile.lock": "Bundler", "Cargo.lock": "Cargo", "go.mod": "Go modules", "pubspec.lock": "Pub" };
  return kinds[name] ?? "Unsupported";
}

const languages: Record<string, string> = { npm: "JavaScript", pnpm: "JavaScript", Yarn: "JavaScript", Bun: "JavaScript", Composer: "PHP", Poetry: "Python", uv: "Python", pylock: "Python", Pipenv: "Python", "pip requirements": "Python", Bundler: "Ruby", Cargo: "Rust", "Go modules": "Go", Pub: "Dart" };

/** The language and package manager a manifest belongs to, such as "PHP · Composer". */
export function inventoryStack(name: string) {
  const kind = inventoryKind(name);
  return languages[kind] ? `${languages[kind]} · ${kind}` : kind;
}

export const tokenPresets: Record<string, { label: string; detail: string; scopes: ApiToken["scopes"] }> = {
  pipeline: { label: "Default-branch pipeline", detail: "Uploads the default branch’s manifests so DepRadar keeps monitoring them, and checks changes against your policies.", scopes: ["projects:read", "inventories:write", "scans:read", "findings:read"] },
  checks: { label: "Pull request checks", detail: "Passes or fails pull and merge requests against your policies. Cannot change what DepRadar monitors.", scopes: ["projects:read", "inventories:check", "scans:read", "findings:read"] },
  onboarding: { label: "Default-branch pipeline + project creation", detail: "Same as the default-branch pipeline, and also creates a project when none exists, for CI templates shared across clients.", scopes: ["projects:read", "projects:write", "inventories:write", "scans:read", "findings:read"] },
  reporting: { label: "Read-only reporting", detail: "Read projects, scans, and findings for dashboards and exports.", scopes: ["projects:read", "scans:read", "findings:read"] },
};

/** Base access for AI assistants over MCP. Neither preset can change findings, alerts, or monitored manifests. */
export const assistantPresets: Record<string, { label: string; detail: string; scopes: ApiToken["scopes"] }> = {
  checks: { label: "Read + lockfile checks", detail: "Reads findings, scans, gate decisions, and package search, and runs check scans on lockfiles you paste.", scopes: ["projects:read", "findings:read", "scans:read", "components:read", "inventories:check"] },
  reading: { label: "Read", detail: "Reads findings, scans, gate decisions, and package search.", scopes: ["projects:read", "findings:read", "scans:read", "components:read"] },
};

/**
 * Changes an assistant may be allowed on top of its base access, each off by default. All of them
 * only increase what DepRadar watches or reports; turning anything off stays with the owner.
 */
export const assistantActions: { scope: ApiToken["scopes"][number]; label: string; detail: string; allProjects?: boolean }[] = [
  { scope: "scans:write", label: "Rescan manifests", detail: "Rescans stored manifests now, as the scheduled check does. Nothing is uploaded." },
  { scope: "monitoring:tighten", label: "Tighten monitoring and alerts", detail: "Turns monitoring and alerts on, checks more often, or alerts on lower severities. Never turns them off or loosens them." },
  { scope: "projects:write", label: "Create projects", detail: "New projects start with monitoring off. Needs a token for all projects.", allProjects: true },
];

export function tokenState(token: ApiToken, now: number) {
  if (token.revoked_at) return "Revoked";
  return now && Date.parse(token.expires_at) <= now ? "Expired" : "Active";
}

export function bytes(size: number) {
  return size < 1024 ? `${size} B` : size < 1024 * 1024 ? `${(size / 1024).toFixed(1)} KB` : `${(size / 1024 / 1024).toFixed(1)} MB`;
}

// People read deliveries by what was sent and what happened, not by internal identifiers.
const DELIVERY_KIND: Record<string, string> = { alert: "Vulnerability alert", digest: "Daily digest", summary: "Backlog summary", backlog: "Backlog summary", test: "Test message", verification: "Verification code" };
const DELIVERY_STATUS: Record<string, string> = { accepted: "Sent", failed: "Failed", cancelled: "Cancelled", bundled: "In a digest", queued: "Queued", sending: "Sending", digest_pending: "Waiting for digest" };
const CHANNEL: Record<string, string> = { email: "Email", telegram: "Telegram" };

export function sentenceCase(value: string) {
  const text = value.replaceAll("_", " ").trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export const deliveryKindLabel = (kind: string) => DELIVERY_KIND[kind] ?? sentenceCase(kind);
export const deliveryStatusLabel = (status: string) => DELIVERY_STATUS[status] ?? sentenceCase(status);
export const channelLabel = (id: string) => CHANNEL[id] ?? sentenceCase(id);

/** "Email", or the person a Telegram chat belongs to. */
export function connectorName(connector: Pick<Connector, "channel" | "label">) {
  if (connector.channel === "email") return connector.label || "Email";
  return connector.label || "Telegram chat";
}

/** Where a delivery went, also for a Telegram chat that was removed since. */
export function deliveryDestination(connectors: Connector[], id: string): { channel: Connector["channel"]; label: string } {
  const connector = connectors.find((item) => item.id === id);
  const channel = connector?.channel ?? (id === "email" ? "email" : "telegram");
  if (!connector) return { channel, label: channelLabel(channel) };
  if (channel === "email") return { channel, label: connectorName(connector) };
  return { channel, label: `Telegram · ${connectorName(connector)}${connector.removed_at ? " (removed)" : ""}` };
}

/** The projects a destination alerts for, in a few words. */
export function scopeSummary(connector: Pick<Connector, "all_projects" | "project_ids">, projects: { id: string; name: string }[]) {
  if (connector.all_projects) return "All projects";
  const names = connector.project_ids.map((id) => projects.find((project) => project.id === id)?.name).filter((name): name is string => Boolean(name));
  if (!names.length) return "No projects";
  return names.length <= 2 ? names.join(", ") : `${names.length} projects`;
}

/** "Daily digest sent", "Test message queued": one line for an activity feed. */
export function deliveryEvent(kind: string, status: string) {
  return `${deliveryKindLabel(kind)} ${deliveryStatusLabel(status).toLowerCase()}`;
}

/** "CI check completed", "Scan failed": the scan's outcome as an activity line. */
export function scanEvent(scan: Scan) {
  const subject = scan.mode === "check" ? "CI check" : "Scan";
  if (scan.status === "running") return `${subject} in progress`;
  return `${subject} ${scanLabel(scan).toLowerCase()}`;
}
