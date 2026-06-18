import { NextResponse } from "next/server";
import { defaultAuditRequest } from "@/lib/evidence/demo-data";
import { getEvidenceAdapter } from "@/lib/evidence/get-adapter";
import { displayFields, redactValue } from "@/lib/evidence/redaction";
import type { EvidencePacket } from "@/lib/evidence/types";

function sanitizePacket(packet: EvidencePacket): EvidencePacket {
  return {
    ...packet,
    findings: packet.findings.map((finding) => ({
      ...finding,
      title: redactValue(finding.title) as string,
      summary: redactValue(finding.summary) as string,
      mappedTechniques: finding.mappedTechniques.map((technique) => redactValue(technique) as string),
    })),
    evidenceRows: packet.evidenceRows.map((row) => ({
      ...row,
      label: redactValue(row.label) as string,
      fields: displayFields(row, true),
    })),
    remediationTasks: packet.remediationTasks.map((task) => ({
      ...task,
      owner: redactValue(task.owner) as string,
      action: redactValue(task.action) as string,
      dryRunCommand: redactValue(task.dryRunCommand) as string,
    })),
  };
}

export async function POST(request: Request) {
  try {
    const body = (await request.json().catch(() => ({}))) as {
      prompt?: string;
      title?: string;
    };

    const adapter = getEvidenceAdapter();
    const packet = await adapter.collectTerminatedUserAccessEvidence({
      ...defaultAuditRequest,
      title: body.title || defaultAuditRequest.title,
      prompt: body.prompt || defaultAuditRequest.prompt,
    });

    return NextResponse.json({ packet: sanitizePacket(packet) });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unknown evidence collection error";
    return NextResponse.json(
      {
        error: message,
        mode: process.env.EVIDENCE_MODE ?? "demo",
      },
      { status: 500 },
    );
  }
}
