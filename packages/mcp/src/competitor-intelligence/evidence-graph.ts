import { createHash } from "node:crypto";
import type { EvidenceFinding, Opportunity, SourcePlane } from "./types.js";
import { canonicalizeJson, computeEvidenceRecordSha256 } from "./integrity.js";
import { evaluateCrossSourceConsistency, getCanonicalSourceIdentity } from "./cross-source-consistency.js";

export interface SourceGraphNode {
  sourceNodeId: string;
  canonicalSourceIdentity: string;
  sourcePlane: SourcePlane;
  sourceName: string;
  sourceUrl?: string;
  findingIds: string[];
  duplicateFindingCount: number;
}

export interface EvidenceGraphNode {
  findingId: string;
  sourceNodeId: string;
  category: string;
  scope: EvidenceFinding["scope"];
  sourcePlane: SourcePlane;
  evidenceClass: EvidenceFinding["evidenceClass"];
  observedAt: string;
  recordSha256: string;
}

export interface OpportunityGraphNode {
  opportunityNodeId: string;
  title: string;
  evidenceIds: string[];
}

export type EvidenceGraphEdgeType =
  | "DERIVED_FROM"
  | "DUPLICATE_OF"
  | "CORROBORATES"
  | "CONFLICTS_WITH"
  | "SUPPORTS_OPPORTUNITY";

export interface EvidenceGraphEdge {
  type: EvidenceGraphEdgeType;
  from: string;
  to: string;
  reason: string;
}

export interface EvidenceGraph {
  schemaVersion: "competitor-evidence-graph-v1.51";
  graphSha256: string;
  sources: SourceGraphNode[];
  evidenceNodes: EvidenceGraphNode[];
  opportunityNodes: OpportunityGraphNode[];
  edges: EvidenceGraphEdge[];
  summary: {
    sourceCount: number;
    evidenceCount: number;
    duplicateEdgeCount: number;
    corroborationEdgeCount: number;
    conflictEdgeCount: number;
    opportunityCount: number;
  };
}

function stableHashId(prefix: string, payload: string): string {
  return `${prefix}:${createHash("sha256").update(payload, "utf8").digest("hex").slice(0, 16)}`;
}

/**
 * Constructs a deterministic evidence and source relationship graph without mutating source records.
 */
export function buildEvidenceGraph(
  findings: EvidenceFinding[],
  opportunities: Opportunity[] = [],
): EvidenceGraph {
  if (!Array.isArray(findings)) throw new Error("Findings must be an array");
  if (!Array.isArray(opportunities)) throw new Error("Opportunities must be an array");

  const sortedFindings = [...findings].sort((a, b) => a.id.localeCompare(b.id));
  const seenIds = new Set<string>();
  for (const f of sortedFindings) {
    if (seenIds.has(f.id)) {
      throw new Error(`Duplicate finding id in evidence graph: ${f.id}`);
    }
    seenIds.add(f.id);
  }
  const sourceMap = new Map<string, { node: SourceGraphNode; findings: EvidenceFinding[] }>();
  const evidenceNodes: EvidenceGraphNode[] = [];
  const edges: EvidenceGraphEdge[] = [];

  for (const finding of sortedFindings) {
    const canonicalIdentity = getCanonicalSourceIdentity(finding);
    const sourceNodeId = stableHashId("src", canonicalIdentity);
    let entry = sourceMap.get(sourceNodeId);
    if (!entry) {
      entry = {
        node: {
          sourceNodeId,
          canonicalSourceIdentity: canonicalIdentity,
          sourcePlane: finding.sourcePlane,
          sourceName: finding.sourceName,
          ...(finding.sourceUrl ? { sourceUrl: finding.sourceUrl } : {}),
          findingIds: [],
          duplicateFindingCount: 0,
        },
        findings: [],
      };
      sourceMap.set(sourceNodeId, entry);
    }
    entry.node.findingIds.push(finding.id);
    entry.findings.push(finding);

    evidenceNodes.push({
      findingId: finding.id,
      sourceNodeId,
      category: finding.category,
      scope: finding.scope,
      sourcePlane: finding.sourcePlane,
      evidenceClass: finding.evidenceClass,
      observedAt: finding.observedAt,
      recordSha256: computeEvidenceRecordSha256(finding),
    });

    edges.push({
      type: "DERIVED_FROM",
      from: `ev:${finding.id}`,
      to: sourceNodeId,
      reason: `Finding ${finding.id} originates from source ${canonicalIdentity}`,
    });
  }

  const sources: SourceGraphNode[] = [...sourceMap.values()]
    .map(({ node }) => {
      node.findingIds.sort((a, b) => a.localeCompare(b));
      node.duplicateFindingCount = Math.max(0, node.findingIds.length - 1);
      for (let i = 1; i < node.findingIds.length; i++) {
        edges.push({
          type: "DUPLICATE_OF",
          from: `ev:${node.findingIds[i]}`,
          to: `ev:${node.findingIds[0]}`,
          reason: `Shares identical canonical source identity (${node.canonicalSourceIdentity})`,
        });
      }
      return node;
    })
    .sort((a, b) => a.sourceNodeId.localeCompare(b.sourceNodeId));

  const consistency = evaluateCrossSourceConsistency(sortedFindings);
  for (const group of consistency.compatibleGroups) {
    if (group.independentSourceCount < 2) continue;
    const repBySource = new Map<string, string>();
    for (const f of group.preservedFindings) {
      const sid = getCanonicalSourceIdentity(f);
      if (!repBySource.has(sid)) repBySource.set(sid, f.id);
    }
    const reps = [...repBySource.values()].sort((a, b) => a.localeCompare(b));
    const edgeType: EvidenceGraphEdgeType =
      group.status === "CONFLICT" || group.status === "INCOMPATIBLE" ? "CONFLICTS_WITH" : "CORROBORATES";
    for (let i = 0; i < reps.length; i++) {
      for (let j = i + 1; j < reps.length; j++) {
        edges.push({
          type: edgeType,
          from: `ev:${reps[i]}`,
          to: `ev:${reps[j]}`,
          reason:
            edgeType === "CONFLICTS_WITH"
              ? group.conflictDetails[0] ?? "Cross-source conflict detected"
              : `Independent sources agree on ${group.category} (${group.measurement})`,
        });
      }
    }
  }

  const opportunityNodes: OpportunityGraphNode[] = [...opportunities]
    .sort((a, b) => a.title.localeCompare(b.title) || a.evidenceIds.join("\u0000").localeCompare(b.evidenceIds.join("\u0000")))
    .map((opp) => {
      const sortedIds = [...new Set(opp.evidenceIds)].sort((a, b) => a.localeCompare(b));
      const opportunityNodeId = stableHashId("opp", `${opp.title}\u0000${sortedIds.join(",")}`);
      for (const id of sortedIds) {
        edges.push({
          type: "SUPPORTS_OPPORTUNITY",
          from: `ev:${id}`,
          to: opportunityNodeId,
          reason: `Evidence ${id} supports opportunity "${opp.title}"`,
        });
      }
      return {
        opportunityNodeId,
        title: opp.title,
        evidenceIds: sortedIds,
      };
    });

  edges.sort((a, b) =>
    a.type.localeCompare(b.type) ||
    a.from.localeCompare(b.from) ||
    a.to.localeCompare(b.to) ||
    a.reason.localeCompare(b.reason),
  );

  const graphDigestPayload = canonicalizeJson({
    schemaVersion: "competitor-evidence-graph-v1.51",
    sources,
    evidenceNodes,
    opportunityNodes,
    edges,
  });
  const graphSha256 = createHash("sha256").update(graphDigestPayload, "utf8").digest("hex");

  return {
    schemaVersion: "competitor-evidence-graph-v1.51",
    graphSha256,
    sources,
    evidenceNodes,
    opportunityNodes,
    edges,
    summary: {
      sourceCount: sources.length,
      evidenceCount: evidenceNodes.length,
      duplicateEdgeCount: edges.filter(e => e.type === "DUPLICATE_OF").length,
      corroborationEdgeCount: edges.filter(e => e.type === "CORROBORATES").length,
      conflictEdgeCount: edges.filter(e => e.type === "CONFLICTS_WITH").length,
      opportunityCount: opportunityNodes.length,
    },
  };
}
