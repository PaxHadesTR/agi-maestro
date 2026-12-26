/**
 * View-model helpers for the cross-project Findings screen (/ui/findings).
 *
 * Combines project metadata (models/projects.js) with each project's latest run's
 * findings (models/run.js) and provides deterministic filtering and anchor links.
 */

import { mapProjectsDocument } from "./projects.js";
import { findingAnchorId, isFindingToDecide, mapFindingsDocument, severityRank } from "./run.js";

export { findingAnchorId, isFindingToDecide, mapFindingsDocument, mapProjectsDocument, severityRank };

/** The findings of one run that still wait for a decision, over every page `fetchPage(runId, offset)` answers. */
export async function countUndecidedForRun(runId, fetchPage) {
  let offset = 0;
  let total = 0;
  while (offset !== null) {
    const page = mapFindingsDocument(await fetchPage(runId, offset));
    total += page.findings.filter(isFindingToDecide).length;
    offset = page.nextOffset;
  }
  return total;
}

/**
 * The undecided findings of every project's latest run: the number on the Findings navigation badge. A run that
 * cannot be read adds nothing; a projects read that fails throws.
 */
export async function countUndecidedFindings(fetchProjects, fetchPage) {
  const { projects } = mapProjectsDocument(await fetchProjects());
  const counts = await Promise.all(
    projects.map(async (project) => {
      if (!project.latestRun || !project.latestRun.id) {
        return 0;
      }
      try {
        return await countUndecidedForRun(project.latestRun.id, fetchPage);
      } catch {
        return 0;
      }
    })
  );
  return counts.reduce((sum, count) => sum + count, 0);
}

export function findingStatusKey(finding) {
  if (!finding) {
    return "OPEN";
  }
  if (finding.activeDecision === "APPLY") {
    return "APPLY";
  }
  if (finding.activeDecision === "DEFER" || finding.lifecycle === "DEFERRED") {
    return "DEFERRED";
  }
  if (finding.activeDecision === "DISMISS" || finding.lifecycle === "DISMISSED") {
    return "DISMISSED";
  }
  if (finding.activeDecision === "SKIP" || finding.lifecycle === "SKIPPED") {
    return "SKIPPED";
  }
  if (finding.lifecycle === "SUPPRESSED") {
    return "SUPPRESSED";
  }
  if (finding.lifecycle === "FIXED" || finding.lifecycle === "RESOLVED") {
    return "FIXED";
  }
  if (finding.lifecycle === "REJECTED" || finding.verificationStatus === "REJECTED") {
    return "REJECTED";
  }
  if (finding.lifecycle === "STALE" || finding.verificationStatus === "STALE") {
    return "STALE";
  }
  if (finding.verificationStatus === "VERIFIED" || finding.verificationStatus === "CONFIRMED") {
    return "VERIFIED";
  }
  if (
    finding.verificationStatus === "PARTIALLY_VERIFIED" ||
    finding.verificationStatus === "PARTIALLY_CONFIRMED"
  ) {
    return "PARTIAL";
  }
  if (finding.verificationStatus === "UNVERIFIABLE") {
    return "UNVERIFIABLE";
  }
  if (finding.verificationStatus === "CANDIDATE") {
    return "CANDIDATE";
  }
  return "OPEN";
}

export function findingRunLink(finding) {
  const runId = encodeURIComponent(finding.runId || "");
  return `/ui/runs/${runId}#${findingAnchorId(finding.findingId)}`;
}

export function findingDetailLink(finding) {
  return `/ui/findings/${encodeURIComponent(finding.findingId || "")}`;
}

export function buildCrossProjectFindings(projects, findingsByProject) {
  const all = [];
  for (const project of projects) {
    const list = findingsByProject.get(project.projectKey) || [];
    for (const item of list) {
      all.push({
        ...item,
        projectName: project.displayName || project.projectKey,
        statusKey: findingStatusKey(item),
        href: findingDetailLink(item),
      });
    }
  }
  all.sort((left, right) => {
    const sev = severityRank(left.severity) - severityRank(right.severity);
    if (sev !== 0) {
      return sev;
    }
    const leftScore = left.learnedRank && typeof left.learnedRank.score === "number"
      ? left.learnedRank.score
      : -1;
    const rightScore = right.learnedRank && typeof right.learnedRank.score === "number"
      ? right.learnedRank.score
      : -1;
    if (leftScore !== rightScore) {
      return rightScore - leftScore;
    }
    return String(left.findingId).localeCompare(String(right.findingId));
  });
  return all;
}

export function extractFindingsFacets(findings) {
  const projects = new Map();
  const severities = new Set();
  const statuses = new Set();
  const checks = new Set();

  for (const item of findings) {
    if (item.projectKey && !projects.has(item.projectKey)) {
      projects.set(item.projectKey, item.projectName || item.projectKey);
    }
    if (item.severity) {
      severities.add(item.severity);
    }
    if (item.statusKey) {
      statuses.add(item.statusKey);
    }
    if (item.checkId) {
      checks.add(item.checkId);
    }
  }

  return {
    projects: Array.from(projects.entries())
      .map(([key, name]) => ({ key, name }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    severities: Array.from(severities).sort((a, b) => severityRank(a) - severityRank(b)),
    statuses: Array.from(statuses).sort(),
    checks: Array.from(checks).sort(),
  };
}

export function filterFindings(findings, filters) {
  const query = String(filters.query || "").trim().toLowerCase();
  return findings.filter((item) => {
    if (filters.project && item.projectKey !== filters.project) {
      return false;
    }
    if (filters.severity && item.severity !== filters.severity) {
      return false;
    }
    if (filters.status && item.statusKey !== filters.status) {
      return false;
    }
    if (filters.check && item.checkId !== filters.check) {
      return false;
    }
    if (query) {
      const haystack = [
        item.findingId,
        item.title,
        item.checkId,
        item.filePath,
        item.symbol,
        item.projectKey,
        item.projectName,
        item.category,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }
    return true;
  });
}
