import { DemoEvidenceAdapter } from "./demo-adapter";
import { SolaMcpAdapter } from "./sola-adapter";

export function getEvidenceAdapter() {
  if (process.env.EVIDENCE_MODE === "live") {
    return new SolaMcpAdapter();
  }
  return new DemoEvidenceAdapter();
}
