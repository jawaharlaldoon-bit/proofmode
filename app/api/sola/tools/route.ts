import { NextResponse } from "next/server";
import { SolaMcpAdapter } from "@/lib/evidence/sola-adapter";

export async function GET() {
  try {
    const tools = await new SolaMcpAdapter().listTools();
    return NextResponse.json({ tools });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unable to list Sola MCP tools";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
