import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ageLabel, buildTimeline, decisionTitle, findingPrompt, percentileLabel, suggestedUpgrade } from "./drawer-format.ts";

describe("percentileLabel", () => {
  test("never prints 100%", () => {
    assert.equal(percentileLabel(1), "Higher than 99.9% of scored CVEs");
    assert.equal(percentileLabel(0.9995), "Higher than 99.9% of scored CVEs");
    assert.equal(percentileLabel(1.4), "Higher than 99.9% of scored CVEs");
  });
  test("keeps precision only near the top", () => {
    assert.equal(percentileLabel(0.994), "Higher than 99.4% of scored CVEs");
    assert.equal(percentileLabel(0.876), "Higher than 88% of scored CVEs");
    assert.equal(percentileLabel(0), "Higher than 0% of scored CVEs");
  });
  test("handles a missing percentile", () => {
    assert.equal(percentileLabel(null), "Percentile unavailable");
  });
});

describe("ageLabel", () => {
  const now = Date.parse("2026-11-04T12:00:00Z");
  test("counts whole days", () => {
    assert.equal(ageLabel(now, "2026-11-04T01:00:00Z"), "under a day");
    assert.equal(ageLabel(now, "2026-11-03T08:00:00Z"), "1 day");
    assert.equal(ageLabel(now, "2026-09-07T12:00:00Z"), 58 + " days");
  });
  test("stops the clock at the resolution date", () => {
    assert.equal(ageLabel(now, "2026-10-01T12:00:00Z", "2026-10-11T12:00:00Z"), "10 days");
  });
});

describe("decisionTitle", () => {
  test("names the known actions and falls back readably", () => {
    assert.equal(decisionTitle("acknowledged"), "Acknowledged");
    assert.equal(decisionTitle("risk_expired"), "Risk acceptance expired");
    assert.equal(decisionTitle("something_new"), "Something new");
  });
});

describe("buildTimeline", () => {
  test("orders detection, decisions and resolution newest first", () => {
    const finding = { id: "f", first_seen_at: "2026-10-01T00:00:00Z", resolved_at: "2026-10-20T00:00:00Z", status: "resolved" };
    const events = buildTimeline(finding, [
      { action: "acknowledged", note: "Triaged", expires_at: null, created_at: "2026-10-05T00:00:00Z" },
      { action: "risk_accepted", note: "Not reachable", expires_at: "2026-12-01T00:00:00Z", created_at: "2026-10-10T00:00:00Z" },
    ]);
    assert.deepEqual(events.map((event) => event.title), ["Resolved", "Risk accepted", "Acknowledged", "Detected"]);
    assert.equal(events[1].expiresAt, "2026-12-01T00:00:00Z");
  });
  test("an open finding has no resolution entry", () => {
    const finding = { id: "f", first_seen_at: "2026-10-01T00:00:00Z", resolved_at: null, status: "open" };
    assert.deepEqual(buildTimeline(finding, []).map((event) => event.title), ["Detected"]);
  });
});

describe("suggestedUpgrade", () => {
  test("prefers the lowest fix on the current major line", () => {
    assert.equal(suggestedUpgrade("16.4.2", ["15.5.29", "16.4.5"]), "16.4.5");
    assert.equal(suggestedUpgrade("16.4.2", ["16.10.0", "16.4.10", "17.0.0"]), "16.4.10");
  });
  test("falls back to the lowest newer fix on another major line", () => {
    assert.equal(suggestedUpgrade("1.2.3", ["3.0.0", "2.1.0", "1.0.0"]), "2.1.0");
  });
  test("ignores a leading v", () => {
    assert.equal(suggestedUpgrade("v1.2.3", ["v1.2.9", "v2.0.0"]), "v1.2.9");
  });
  test("returns null when no fix is newer", () => {
    assert.equal(suggestedUpgrade("2.0.0", ["1.9.9"]), null);
    assert.equal(suggestedUpgrade("2.0.0", []), null);
  });
});

describe("findingPrompt", () => {
  const base = { package_name: "next", ecosystem: "npm", package_version: "16.4.2", fixed_versions: ["15.5.29", "16.4.5"], summary: "Next.js: Cross-client response injection" };
  test("names the package, versions and summary", () => {
    assert.equal(findingPrompt(base), "- next - npm - current version (16.4.2) - upgrade to (16.4.5)\nSummary:\nNext.js: Cross-client response injection");
  });
  test("says when no fix exists and fills a missing summary", () => {
    assert.equal(findingPrompt({ ...base, fixed_versions: [], summary: " " }), "- next - npm - current version (16.4.2) - no fixed version is published yet\nSummary:\nThis package version is affected by a published advisory.");
  });
});
