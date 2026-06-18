import { NextResponse } from "next/server";
import { defaultAuditRequest } from "@/lib/evidence/demo-data";
import { getEvidenceAdapter } from "@/lib/evidence/get-adapter";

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

    return NextResponse.json({ packet });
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
