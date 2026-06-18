import { createDemoPacket } from "./demo-data";
import type { AuditRequest, EvidenceAdapter } from "./types";

export class DemoEvidenceAdapter implements EvidenceAdapter {
  async collectTerminatedUserAccessEvidence(request: AuditRequest) {
    await new Promise((resolve) => setTimeout(resolve, 450));
    return createDemoPacket(request);
  }
}
