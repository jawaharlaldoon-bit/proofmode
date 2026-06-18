"use client";

import {
  AlertTriangle,
  ArrowRight,
  BadgeCheck,
  Braces,
  CheckCircle2,
  Cloud,
  Download,
  Eye,
  EyeOff,
  FileCheck2,
  Github,
  KeyRound,
  LockKeyhole,
  Play,
  ShieldCheck,
  Sparkles,
  UserRoundX,
} from "lucide-react";
import { useState } from "react";
import { defaultAuditRequest } from "@/lib/evidence/demo-data";
import { displayFields } from "@/lib/evidence/redaction";
import type { ControlCheck, EvidencePacket, EvidenceRow, Finding, SourceSystem } from "@/lib/evidence/types";

const sourceIcons: Record<SourceSystem, React.ReactNode> = {
  Okta: <UserRoundX className="h-4 w-4" />,
  GitHub: <Github className="h-4 w-4" />,
  AWS: <Cloud className="h-4 w-4" />,
  Sola: <Sparkles className="h-4 w-4" />,
};

const severityTone: Record<string, string> = {
  PASS: "bg-mint text-pass border-emerald-200",
  LOW: "bg-slate-100 text-steel border-slate-200",
  MEDIUM: "bg-amber text-warn border-amber-200",
  HIGH: "bg-rose text-fail border-red-200",
  CRITICAL: "bg-fail text-white border-fail",
};

function StatusPill({ status }: { status: ControlCheck["status"] }) {
  const copy = status === "pass" ? "Pass" : status === "fail" ? "Exception" : "Running";
  return (
    <span
      className={`inline-flex h-7 items-center rounded-full border px-3 text-xs font-semibold ${
        status === "pass"
          ? "border-emerald-200 bg-mint text-pass"
          : status === "fail"
            ? "border-red-200 bg-rose text-fail"
            : "border-blue-200 bg-blue-50 text-signal"
      }`}
    >
      {copy}
    </span>
  );
}

function SourceBadge({ source }: { source: SourceSystem }) {
  return (
    <span className="inline-flex h-7 items-center gap-1.5 rounded-full border border-line bg-white px-2.5 text-xs font-semibold text-steel">
      {sourceIcons[source]}
      {source}
    </span>
  );
}

function FindingPanel({ finding }: { finding: Finding }) {
  return (
    <article className="rounded-lg border border-line bg-white p-4 shadow-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-full border px-2.5 py-1 text-xs font-bold ${severityTone[finding.severity]}`}>
              {finding.severity}
            </span>
            <span className="text-xs font-semibold text-steel">Risk score {finding.score}/100</span>
          </div>
          <h3 className="mt-3 text-base font-bold text-ink">{finding.title}</h3>
        </div>
        <AlertTriangle className="h-5 w-5 text-fail" />
      </div>
      <p className="mt-2 text-sm leading-6 text-steel">{finding.summary}</p>
      <div className="mt-3 flex flex-wrap gap-2">
        {finding.mappedTechniques.map((technique) => (
          <span key={technique} className="rounded-md bg-slate-100 px-2 py-1 text-xs font-semibold text-steel">
            {technique}
          </span>
        ))}
      </div>
    </article>
  );
}

function EvidenceRowView({ row, redacted }: { row: EvidenceRow; redacted: boolean }) {
  const fields = displayFields(row, redacted);

  return (
    <article className="rounded-lg border border-line bg-white p-4 shadow-panel">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <SourceBadge source={row.source} />
          <span className="text-sm font-bold text-ink">{row.label}</span>
        </div>
        <span className="text-xs font-semibold text-slate-500">{new Date(row.observedAt).toLocaleString()}</span>
      </div>
      <dl className="mt-4 grid grid-cols-1 gap-2 text-sm md:grid-cols-2">
        {Object.entries(fields).map(([key, value]) => (
          <div key={key} className="min-w-0 rounded-md bg-paper px-3 py-2">
            <dt className="text-[11px] font-bold uppercase tracking-normal text-slate-500">{key}</dt>
            <dd className="mt-1 break-words font-semibold text-steel">{String(value)}</dd>
          </div>
        ))}
      </dl>
    </article>
  );
}

function SourceMap({ packet }: { packet: EvidencePacket }) {
  return (
    <section className="source-rail rounded-lg border border-line bg-white p-4 shadow-panel">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-bold uppercase tracking-normal text-steel">Sola-backed evidence map</h2>
          <p className="mt-1 text-sm text-steel">One packet, four context layers, exact checks and source rows.</p>
        </div>
        <Braces className="h-5 w-5 text-signal" />
      </div>
      <div className="mt-4 grid gap-3 md:grid-cols-4">
        {packet.sourceMap.map((item, index) => (
          <div key={`${item.source}-${index}`} className="rounded-lg border border-line bg-white/95 p-3">
            <div className="flex items-center justify-between">
              <SourceBadge source={item.source} />
              <span className="text-lg font-black text-ink">{item.records}</span>
            </div>
            <p className="mt-3 text-xs leading-5 text-steel">{item.purpose}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

function exportPacket(packet: EvidencePacket, redacted: boolean) {
  const evidence = packet.evidenceRows.map((row) => ({
    source: row.source,
    label: row.label,
    observedAt: row.observedAt,
    fields: displayFields(row, redacted),
  }));

  const payload = {
    title: "ProofMode Evidence Packet",
    generatedBy: "ProofMode",
    request: packet.request.prompt,
    generatedAt: packet.generatedAt,
    summary: packet.summary,
    checks: packet.checks,
    findings: packet.findings,
    evidence,
    remediationTasks: packet.remediationTasks,
  };

  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "proofmode-evidence-packet.json";
  anchor.click();
  URL.revokeObjectURL(url);
}

export default function Home() {
  const [requestText, setRequestText] = useState(defaultAuditRequest.prompt);
  const [packet, setPacket] = useState<EvidencePacket | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [redacted, setRedacted] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const runEvidence = async () => {
    setIsRunning(true);
    setError(null);
    try {
      const response = await fetch("/api/evidence", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          title: defaultAuditRequest.title,
          prompt: requestText,
        }),
      });
      const data = (await response.json()) as {
        packet?: EvidencePacket;
        error?: string;
      };
      if (!response.ok || !data.packet) {
        throw new Error(data.error ?? "Evidence collection failed");
      }
      setPacket(data.packet);
    } catch (runError) {
      setError(runError instanceof Error ? runError.message : "Evidence collection failed");
    } finally {
      setIsRunning(false);
    }
  };

  const activePacket = packet;
  const failedChecks = activePacket?.checks.filter((check) => check.status === "fail").length ?? 0;

  return (
    <main className="min-h-screen">
      <header className="border-b border-line bg-white">
        <div className="mx-auto flex max-w-7xl flex-col gap-4 px-4 py-5 md:flex-row md:items-center md:justify-between lg:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-ink text-white">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <p className="text-xs font-bold uppercase tracking-normal text-signal">ProofMode</p>
              <h1 className="text-xl font-black text-ink">Audit evidence from question to proof packet</h1>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <SourceBadge source="GitHub" />
            <SourceBadge source="AWS" />
            <SourceBadge source="Sola" />
            <span className="rounded-full border border-blue-200 bg-blue-50 px-3 py-1.5 text-xs font-bold text-signal">
              Live evidence ready
            </span>
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-7xl gap-5 px-4 py-5 lg:grid-cols-[360px_1fr] lg:px-6">
        <aside className="space-y-4">
          <section className="rounded-lg border border-line bg-white p-4 shadow-panel">
            <div className="flex items-center gap-2">
              <FileCheck2 className="h-5 w-5 text-signal" />
              <h2 className="text-base font-black text-ink">Audit Inbox</h2>
            </div>
            <p className="mt-2 text-sm leading-6 text-steel">
              Paste an auditor request. ProofMode maps it to live Sola checks across GitHub repository security and AWS cloud posture.
            </p>
            <textarea
              value={requestText}
              onChange={(event) => setRequestText(event.target.value)}
              className="mt-4 min-h-36 w-full resize-none rounded-lg border border-line bg-paper p-3 text-sm font-semibold leading-6 text-ink outline-none ring-signal/20 focus:ring-4"
            />
            <button
              type="button"
              onClick={runEvidence}
              disabled={isRunning}
              className="mt-3 inline-flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-ink px-4 text-sm font-bold text-white transition hover:bg-steel disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Play className="h-4 w-4" />
              {isRunning ? "Collecting evidence..." : "Run Evidence"}
            </button>
            {error ? (
              <div className="mt-3 rounded-lg border border-red-200 bg-rose p-3 text-sm font-semibold leading-6 text-fail">
                {error}
              </div>
            ) : null}
          </section>

          <section className="rounded-lg border border-line bg-white p-4 shadow-panel">
            <div className="flex items-center gap-2">
              <LockKeyhole className="h-5 w-5 text-pass" />
              <h2 className="text-base font-black text-ink">Packet Controls</h2>
            </div>
            <button
              type="button"
              onClick={() => setRedacted((value) => !value)}
              className="mt-4 inline-flex h-10 w-full items-center justify-center gap-2 rounded-lg border border-line bg-paper px-3 text-sm font-bold text-ink transition hover:bg-white"
            >
              {redacted ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              {redacted ? "Redaction enabled" : "Raw evidence visible"}
            </button>
            <button
              type="button"
              onClick={() => activePacket && exportPacket(activePacket, redacted)}
              disabled={!activePacket}
              className="mt-2 inline-flex h-10 w-full items-center justify-center gap-2 rounded-lg border border-line bg-white px-3 text-sm font-bold text-ink transition hover:bg-paper disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Download className="h-4 w-4" />
              Export packet
            </button>
          </section>

          <section className="rounded-lg border border-line bg-white p-4 shadow-panel">
            <h2 className="text-base font-black text-ink">Demo Readiness</h2>
            <div className="mt-4 space-y-3">
              {[
                "GitHub and AWS evidence runs through Sola MCP.",
                "Redaction protects account IDs, keys, ARNs, emails, and sensitive repo names.",
                "Demo mode remains available if a live source is unavailable.",
              ].map((item) => (
                <div key={item} className="flex gap-2 text-sm font-semibold text-steel">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-pass" />
                  <span>{item}</span>
                </div>
              ))}
            </div>
          </section>
        </aside>

        <section className="space-y-5">
          <div className="grid gap-3 md:grid-cols-4">
            <div className="rounded-lg border border-line bg-white p-4 shadow-panel">
              <p className="text-xs font-bold uppercase tracking-normal text-slate-500">Packet status</p>
              <p className="mt-2 text-2xl font-black text-ink">{activePacket ? "Ready" : "Not run"}</p>
              {activePacket ? (
                <p className="mt-1 text-xs font-bold uppercase tracking-normal text-slate-500">{activePacket.mode} mode</p>
              ) : null}
            </div>
            <div className="rounded-lg border border-line bg-white p-4 shadow-panel">
              <p className="text-xs font-bold uppercase tracking-normal text-slate-500">Controls</p>
              <p className="mt-2 text-2xl font-black text-ink">{activePacket?.checks.length ?? 14}</p>
            </div>
            <div className="rounded-lg border border-line bg-white p-4 shadow-panel">
              <p className="text-xs font-bold uppercase tracking-normal text-slate-500">Exceptions</p>
              <p className="mt-2 text-2xl font-black text-fail">{failedChecks}</p>
            </div>
            <div className="rounded-lg border border-line bg-white p-4 shadow-panel">
              <p className="text-xs font-bold uppercase tracking-normal text-slate-500">Evidence rows</p>
              <p className="mt-2 text-2xl font-black text-ink">{activePacket?.evidenceRows.length ?? 0}</p>
            </div>
          </div>

          {!activePacket ? (
            <section className="rounded-lg border border-line bg-white p-8 text-center shadow-panel">
              <BadgeCheck className="mx-auto h-10 w-10 text-signal" />
              <h2 className="mt-4 text-2xl font-black text-ink">Ready to collect evidence</h2>
              <p className="mx-auto mt-2 max-w-2xl text-sm leading-6 text-steel">
                Run the audit request to generate a packet with source rows, control outcomes, redaction, and remediation tasks.
              </p>
            </section>
          ) : (
            <>
              <SourceMap packet={activePacket} />

              <section className="rounded-lg border border-line bg-white p-4 shadow-panel">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-black text-ink">Evidence Run</h2>
                    <p className="mt-1 text-sm text-steel">{activePacket.summary}</p>
                  </div>
                  <span className="rounded-full border border-red-200 bg-rose px-3 py-1.5 text-xs font-bold text-fail">
                    {activePacket.findings.length} findings
                  </span>
                </div>
                <div className="mt-4 grid gap-3">
                  {activePacket.checks.map((check) => (
                    <article key={check.id} className="rounded-lg border border-line bg-paper p-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <h3 className="font-bold text-ink">{check.title}</h3>
                          <p className="mt-1 text-sm leading-6 text-steel">{check.description}</p>
                        </div>
                        <StatusPill status={check.status} />
                      </div>
                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        {check.sourceSystems.map((source) => (
                          <SourceBadge key={source} source={source} />
                        ))}
                        <span className="inline-flex h-7 items-center gap-1 rounded-full border border-line bg-white px-2.5 text-xs font-semibold text-steel">
                          <KeyRound className="h-3.5 w-3.5" />
                          {check.solaQueryName}
                        </span>
                      </div>
                    </article>
                  ))}
                </div>
              </section>

              <section className="grid gap-4 lg:grid-cols-2">
                {activePacket.findings.map((finding) => (
                  <FindingPanel key={finding.id} finding={finding} />
                ))}
              </section>

              <section className="rounded-lg border border-line bg-white p-4 shadow-panel">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-black text-ink">Evidence Packet</h2>
                    <p className="mt-1 text-sm text-steel">
                      Exact rows used to justify the pass/fail decision. Redaction is on by default.
                    </p>
                  </div>
                  <span className="text-xs font-bold text-slate-500">
                    Generated {new Date(activePacket.generatedAt).toLocaleString()}
                  </span>
                </div>
                <div className="mt-4 grid gap-3">
                  {activePacket.evidenceRows.map((row) => (
                    <EvidenceRowView key={row.id} row={row} redacted={redacted} />
                  ))}
                </div>
              </section>

              <section className="rounded-lg border border-line bg-white p-4 shadow-panel">
                <div className="flex items-center gap-2">
                  <ArrowRight className="h-5 w-5 text-signal" />
                  <h2 className="text-lg font-black text-ink">Fix Queue</h2>
                </div>
                <div className="mt-4 grid gap-3 lg:grid-cols-2">
                  {activePacket.remediationTasks.map((task) => (
                    <article key={task.id} className="rounded-lg border border-line bg-paper p-4">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <SourceBadge source={task.system} />
                        <span className="rounded-full border border-red-200 bg-rose px-2.5 py-1 text-xs font-bold text-fail">
                          {task.due}
                        </span>
                      </div>
                      <h3 className="mt-3 text-sm font-black text-ink">{task.owner}</h3>
                      <p className="mt-2 text-sm leading-6 text-steel">{task.action}</p>
                      <code className="mt-3 block overflow-x-auto rounded-md bg-ink p-3 text-xs font-semibold text-white">
                        {task.dryRunCommand}
                      </code>
                    </article>
                  ))}
                </div>
              </section>
            </>
          )}
        </section>
      </div>
    </main>
  );
}
