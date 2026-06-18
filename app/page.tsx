"use client";

import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BadgeCheck,
  Braces,
  CheckCircle2,
  ClipboardCheck,
  Cloud,
  Database,
  Download,
  Eye,
  EyeOff,
  FileCheck2,
  FileJson,
  Github,
  KeyRound,
  Layers3,
  Loader2,
  LockKeyhole,
  Play,
  SearchCheck,
  ShieldAlert,
  Sparkles,
  TerminalSquare,
  UserRoundX,
  Zap,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { GradientDots } from "@/components/ui/gradient-dots";
import { defaultAuditRequest } from "@/lib/evidence/demo-data";
import { displayFields } from "@/lib/evidence/redaction";
import type { ControlCheck, EvidencePacket, EvidenceRow, Finding, SourceSystem } from "@/lib/evidence/types";

const LANDING_VIDEO_URL =
  "https://d8j0ntlcm91z4.cloudfront.net/user_38xzZboKViGWJOttwIXH07lWA1P/hf_20260328_115001_bcdaa3b4-03de-47e7-ad63-ae3e392c32d4.mp4";

const sourceIcons: Record<SourceSystem, React.ReactNode> = {
  Okta: <UserRoundX className="h-4 w-4" />,
  GitHub: <Github className="h-4 w-4" />,
  AWS: <Cloud className="h-4 w-4" />,
  Sola: <Sparkles className="h-4 w-4" />,
};

const sourceTone: Record<SourceSystem, string> = {
  Okta: "border-white/10 bg-slate-950/60 text-slate-200",
  GitHub: "border-white/10 bg-slate-950/60 text-slate-200",
  AWS: "border-white/10 bg-slate-950/60 text-slate-200",
  Sola: "border-blue-400/30 bg-blue-500/10 text-blue-200",
};

const severityTone: Record<string, string> = {
  PASS: "bg-emerald-500/10 text-emerald-300 border-emerald-400/25",
  LOW: "bg-slate-500/10 text-slate-300 border-white/10",
  MEDIUM: "bg-amber-500/10 text-amber-300 border-amber-400/25",
  HIGH: "bg-red-500/10 text-red-300 border-red-400/25",
  CRITICAL: "bg-red-500 text-white border-red-400",
};

function StatusPill({ status }: { status: ControlCheck["status"] }) {
  const copy = status === "pass" ? "Pass" : status === "fail" ? "Exception" : "Running";
  return (
    <span
      className={`inline-flex h-7 shrink-0 items-center rounded-full border px-3 text-xs font-semibold ${
        status === "pass"
          ? "border-emerald-400/25 bg-emerald-500/10 text-emerald-300"
          : status === "fail"
            ? "border-red-400/25 bg-red-500/10 text-red-300"
            : "border-blue-400/25 bg-blue-500/10 text-blue-200"
      }`}
    >
      {copy}
    </span>
  );
}

function SourceBadge({ source, compact = false }: { source: SourceSystem; compact?: boolean }) {
  return (
    <span
      className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium ${sourceTone[source]}`}
    >
      {sourceIcons[source]}
      {compact ? null : source}
    </span>
  );
}

function SectionHeader({
  icon,
  title,
  eyebrow,
  action,
}: {
  icon?: React.ReactNode;
  title: string;
  eyebrow?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="flex min-w-0 items-start gap-3">
        {icon ? (
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-white/10 bg-blue-500/10 text-blue-200">
            {icon}
          </div>
        ) : null}
        <div className="min-w-0">
          {eyebrow ? <p className="text-xs font-bold uppercase tracking-normal text-slate-400">{eyebrow}</p> : null}
          <h2 className="text-base font-semibold text-white">{title}</h2>
        </div>
      </div>
      {action}
    </div>
  );
}

function MetricCard({
  label,
  value,
  hint,
  tone = "neutral",
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: "neutral" | "good" | "bad" | "blue";
}) {
  const valueTone =
    tone === "bad"
      ? "text-red-300"
      : tone === "good"
        ? "text-emerald-300"
        : tone === "blue"
          ? "text-blue-200"
          : "text-white";
  return (
    <div className="rounded-lg border border-white/10 bg-slate-950/45 p-4 shadow-panel">
      <p className="text-[11px] font-medium uppercase tracking-normal text-slate-400">{label}</p>
      <div className={`mt-2 text-2xl font-semibold leading-none ${valueTone}`}>{value}</div>
      {hint ? <p className="mt-2 min-h-5 text-xs font-medium text-slate-400">{hint}</p> : null}
    </div>
  );
}

function FindingPanel({ finding }: { finding: Finding }) {
  return (
    <article className="rounded-lg border border-white/10 bg-[#1b2130] p-4 shadow-panel transition hover:border-blue-400/30">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-md border px-2.5 py-1 text-xs font-semibold ${severityTone[finding.severity]}`}>
              {finding.severity}
            </span>
            <span className="text-xs font-medium text-slate-400">Risk score {finding.score}/100</span>
          </div>
          <h3 className="mt-3 text-base font-semibold text-white">{finding.title}</h3>
        </div>
        <div className="flex h-8 w-8 items-center justify-center rounded-md bg-red-500/10 text-red-300">
          <AlertTriangle className="h-5 w-5" />
        </div>
      </div>
      <p className="mt-2 text-sm leading-6 text-slate-300">{finding.summary}</p>
      <div className="mt-4 flex flex-wrap gap-2">
        {finding.mappedTechniques.map((technique) => (
          <span key={technique} className="rounded-md bg-slate-950/60 px-2 py-1 text-xs font-medium text-slate-300">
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
    <article className="rounded-lg border border-white/10 bg-[#1b2130] p-4 shadow-panel">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2">
          <SourceBadge source={row.source} />
          <span className="min-w-0 truncate text-sm font-semibold text-white">{row.label}</span>
        </div>
        <span className="text-xs font-medium text-slate-400">{new Date(row.observedAt).toLocaleString()}</span>
      </div>
      <dl className="mt-4 grid grid-cols-1 gap-2 text-sm md:grid-cols-2 xl:grid-cols-3">
        {Object.entries(fields).map(([key, value]) => (
          <div key={key} className="min-w-0 rounded-md border border-white/10 bg-slate-950/50 px-3 py-2">
            <dt className="text-[11px] font-medium uppercase tracking-normal text-slate-400">{key}</dt>
            <dd className="mt-1 break-words font-medium text-slate-300">{String(value)}</dd>
          </div>
        ))}
      </dl>
    </article>
  );
}

function SourceMap({ packet }: { packet: EvidencePacket }) {
  return (
    <section className="source-rail rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
      <SectionHeader
        icon={<Braces className="h-5 w-5" />}
        eyebrow="Sola MCP trace"
        title="Source-backed evidence map"
        action={
          <span className="rounded-md border border-blue-400/25 bg-blue-500/10 px-3 py-1.5 text-xs font-medium text-blue-200">
            Read-only queries
          </span>
        }
      />
      <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {packet.sourceMap.map((item, index) => (
          <div key={`${item.source}-${index}`} className="rounded-lg border border-white/10 bg-slate-950/45 p-3">
            <div className="flex items-center justify-between gap-3">
              <SourceBadge source={item.source} />
              <span className="text-lg font-semibold text-white">{item.records}</span>
            </div>
            <p className="mt-3 text-xs leading-5 text-slate-300">{item.purpose}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

function LandingPage({ onOpen }: { onOpen: () => void }) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const fadeFrameRef = useRef<number | null>(null);
  const fadingOutRef = useRef(false);

  const cancelFade = () => {
    if (fadeFrameRef.current !== null) {
      window.cancelAnimationFrame(fadeFrameRef.current);
      fadeFrameRef.current = null;
    }
  };

  const fadeVideo = (targetOpacity: number, duration = 500) => {
    const video = videoRef.current;
    if (!video) {
      return;
    }

    cancelFade();
    const startOpacity = Number.parseFloat(video.style.opacity || "0");
    const startedAt = performance.now();

    const tick = (now: number) => {
      const progress = Math.min((now - startedAt) / duration, 1);
      const nextOpacity = startOpacity + (targetOpacity - startOpacity) * progress;
      video.style.opacity = String(nextOpacity);

      if (progress < 1) {
        fadeFrameRef.current = window.requestAnimationFrame(tick);
      } else {
        fadeFrameRef.current = null;
      }
    };

    fadeFrameRef.current = window.requestAnimationFrame(tick);
  };

  useEffect(() => {
    const video = videoRef.current;
    const ensureVideoVisible = () => {
      if (!video || fadingOutRef.current) {
        return;
      }

      if (video.readyState >= 2) {
        void video.play();
        fadeVideo(1);
      }
    };

    const fallbackTimer = window.setTimeout(ensureVideoVisible, 250);
    video?.addEventListener("canplay", ensureVideoVisible);

    return () => {
      window.clearTimeout(fallbackTimer);
      video?.removeEventListener("canplay", ensureVideoVisible);
      cancelFade();
    };
  }, []);

  const handleVideoReady = () => {
    const video = videoRef.current;
    if (!video) {
      return;
    }

    video.style.opacity = "0";
    fadingOutRef.current = false;
    void video.play();
    fadeVideo(1);
  };

  const handleTimeUpdate = () => {
    const video = videoRef.current;
    if (!video || !Number.isFinite(video.duration) || fadingOutRef.current) {
      return;
    }

    if (video.duration - video.currentTime <= 0.55) {
      fadingOutRef.current = true;
      fadeVideo(0);
    }
  };

  const handleEnded = () => {
    const video = videoRef.current;
    if (!video) {
      return;
    }

    cancelFade();
    video.style.opacity = "0";
    window.setTimeout(() => {
      video.currentTime = 0;
      fadingOutRef.current = false;
      void video.play();
      fadeVideo(1);
    }, 100);
  };

  return (
    <main className="relative min-h-screen overflow-hidden bg-black text-white">
      <video
        ref={videoRef}
        className="absolute inset-0 h-full w-full translate-y-[17%] scale-125 object-cover"
        src={LANDING_VIDEO_URL}
        muted
        autoPlay
        playsInline
        preload="auto"
        style={{ opacity: 0 }}
        onLoadedData={handleVideoReady}
        onTimeUpdate={handleTimeUpdate}
        onEnded={handleEnded}
      />
      <div className="absolute inset-0 bg-black/35" />
      <div className="absolute inset-x-0 top-0 h-40 bg-gradient-to-b from-black/60 to-transparent" />
      <div className="absolute inset-x-0 bottom-0 h-52 bg-gradient-to-t from-black/75 to-transparent" />

      <nav className="relative z-20 px-5 py-6">
        <div className="liquid-glass mx-auto flex max-w-5xl items-center justify-between rounded-full px-5 py-3">
          <div className="flex items-center gap-2">
            <span className="flex h-8 w-8 items-center justify-center overflow-hidden rounded-full bg-black/30">
              <img src="/proofmode-logo.png" alt="ProofMode logo" className="h-8 w-8 object-cover" />
            </span>
            <span className="text-sm font-semibold tracking-wide text-white">ProofMode</span>
          </div>
          <span className="hidden text-sm font-medium text-white/60 sm:inline">Sola MCP / GitHub / AWS</span>
        </div>
      </nav>

      <section className="relative z-10 flex min-h-[calc(100vh-96px)] flex-col items-center justify-center px-6 pb-20 text-center md:-translate-y-[6%]">
        <p className="mb-5 text-xs font-semibold uppercase tracking-[0.24em] text-white/60">
          Source-backed security evidence
        </p>
        <h1
          className="max-w-4xl text-6xl leading-[0.92] tracking-normal text-white md:text-7xl lg:text-8xl"
          style={{ fontFamily: "'Instrument Serif', serif" }}
        >
          ProofMode
        </h1>
        <p className="mt-6 max-w-xl text-base leading-7 text-white/80 md:text-lg">
          Turn an audit request into a live, redacted proof packet across GitHub and AWS.
        </p>
        <div className="liquid-glass mt-7 inline-flex items-center gap-3 rounded-full px-4 py-2 text-sm font-medium text-white/80">
          <span className="flex h-8 w-8 items-center justify-center overflow-hidden rounded-full bg-white">
            <img src="/sola-security-logo.png" alt="Sola Security logo" className="h-7 w-7 object-contain" />
          </span>
          <span>
            Powered by <span className="font-semibold text-white">Sola Security</span>
          </span>
        </div>
        <button
          type="button"
          onClick={onOpen}
          className="liquid-glass mt-9 inline-flex h-12 items-center justify-center gap-2 rounded-full px-6 text-sm font-semibold text-white transition hover:bg-white/5 focus:outline-none focus:ring-2 focus:ring-white/60"
        >
          Open command center
          <ArrowRight className="h-4 w-4" />
        </button>
      </section>
    </main>
  );
}

function LoadingState() {
  const steps = ["Classifying request", "Querying Sola MCP", "Correlating source rows", "Building fix queue"];
  return (
    <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-[11px] font-medium uppercase tracking-normal text-blue-200">Evidence run in progress</p>
          <h2 className="mt-1 text-xl font-semibold text-white">Collecting source-backed proof</h2>
        </div>
        <Loader2 className="h-6 w-6 animate-spin text-blue-200" />
      </div>
      <div className="mt-6 grid gap-3 md:grid-cols-4">
        {steps.map((step, index) => (
          <div key={step} className="rounded-lg border border-white/10 bg-slate-950/45 p-3">
            <div className="flex items-center gap-2">
              <span className="flex h-6 w-6 items-center justify-center rounded-md bg-blue-500/80 text-xs font-semibold text-white">
                {index + 1}
              </span>
              <p className="text-sm font-medium text-white">{step}</p>
            </div>
            <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-slate-800">
              <div className="h-full w-2/3 animate-pulse rounded-full bg-blue-300" />
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

function EmptyState() {
  return (
    <section className="rounded-lg border border-white/10 bg-[#1b2130] p-6 shadow-panel">
      <div className="mx-auto flex max-w-3xl flex-col items-center text-center">
        <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-blue-500/10 text-blue-200">
          <BadgeCheck className="h-7 w-7" />
        </div>
        <h2 className="mt-4 text-xl font-semibold text-white">Ready to collect evidence</h2>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
          Run the audit request to generate an auditor-ready packet with exact source rows, control outcomes,
          redaction, findings, and remediation tasks.
        </p>
      </div>
      <div className="mt-8 grid gap-3 md:grid-cols-3">
        {[
          { icon: <SearchCheck className="h-5 w-5" />, title: "Map controls", copy: "Turn the question into deterministic checks." },
          { icon: <Database className="h-5 w-5" />, title: "Query sources", copy: "Pull GitHub and AWS evidence through Sola MCP." },
          { icon: <FileJson className="h-5 w-5" />, title: "Package proof", copy: "Export redacted rows and fix actions." },
        ].map((item) => (
          <div key={item.title} className="rounded-lg border border-white/10 bg-slate-950/45 p-4">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-blue-500/10 text-blue-200 shadow-panel">
              {item.icon}
            </div>
            <h3 className="mt-3 text-sm font-semibold text-white">{item.title}</h3>
            <p className="mt-1 text-sm leading-5 text-slate-300">{item.copy}</p>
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
  const [showCommandCenter, setShowCommandCenter] = useState(false);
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
  const passedChecks = activePacket?.checks.filter((check) => check.status === "pass").length ?? 0;
  const packetStatus = activePacket ? "Ready" : isRunning ? "Running" : "Not run";

  if (!showCommandCenter) {
    return <LandingPage onOpen={() => setShowCommandCenter(true)} />;
  }

  return (
    <main className="relative min-h-screen overflow-hidden bg-[#151922]">
      <GradientDots
        dotSize={6}
        spacing={16}
        duration={38}
        colorCycleDuration={16}
        backgroundColor="#121722"
        className="pointer-events-none opacity-[0.42]"
      />
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_50%_0%,rgba(71,85,105,0.18),rgba(21,25,34,0.70)_46%,rgba(21,25,34,0.90)_100%)]" />
      <header className="sticky top-0 z-20 border-b border-white/10 bg-[#111827]/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-3 md:flex-row md:items-center md:justify-between lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-ink shadow-sm">
              <img src="/proofmode-logo.png" alt="ProofMode logo" className="h-full w-full object-cover" />
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-medium uppercase tracking-normal text-blue-200">ProofMode</p>
              <h1 className="truncate text-lg font-semibold text-white md:text-xl">
                Audit evidence from question to proof packet
              </h1>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <SourceBadge source="GitHub" />
            <SourceBadge source="AWS" />
            <SourceBadge source="Sola" />
            <span className="inline-flex h-7 items-center gap-2 rounded-md border border-emerald-400/25 bg-emerald-500/10 px-3 text-xs font-medium text-emerald-300">
              <span className="h-2 w-2 rounded-full bg-emerald-300" />
              Live evidence ready
            </span>
          </div>
        </div>
      </header>

      <div className="relative z-10 mx-auto grid max-w-7xl gap-5 px-4 py-5 lg:grid-cols-[360px_minmax(0,1fr)] lg:px-6">
        <aside className="space-y-4 lg:sticky lg:top-24 lg:self-start">
          <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
            <SectionHeader icon={<FileCheck2 className="h-5 w-5" />} eyebrow="Command center" title="Audit Inbox" />
            <p className="mt-3 text-sm leading-6 text-slate-300">
              Ask ProofMode for source-backed proof. The live path runs read-only Sola checks across GitHub and AWS.
            </p>
            <label htmlFor="audit-request" className="mt-5 block text-[11px] font-semibold uppercase tracking-normal text-slate-400">
              Audit request
            </label>
            <textarea
              id="audit-request"
              value={requestText}
              onChange={(event) => setRequestText(event.target.value)}
              className="mt-2 min-h-36 w-full resize-none rounded-lg border border-white/10 bg-slate-950/50 p-3 text-sm font-medium leading-6 text-slate-100 outline-none ring-blue-300/15 transition placeholder:text-slate-500 focus:border-blue-300/60 focus:bg-slate-950/70 focus:ring-4"
            />
            <button
              type="button"
              onClick={runEvidence}
              disabled={isRunning || requestText.trim().length === 0}
              className="mt-4 inline-flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-blue-500 px-4 text-sm font-semibold text-white shadow-sm transition hover:bg-blue-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isRunning ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              {isRunning ? "Collecting evidence..." : "Run Evidence"}
            </button>
            {error ? (
              <div className="mt-3 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm font-medium leading-6 text-red-300">
                {error}
              </div>
            ) : null}
          </section>

          <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
            <SectionHeader icon={<LockKeyhole className="h-5 w-5" />} eyebrow="Sharing controls" title="Packet Actions" />
            <div className="mt-4 grid grid-cols-1 gap-2">
              <button
                type="button"
                onClick={() => setRedacted((value) => !value)}
                className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border border-white/10 bg-slate-950/45 px-3 text-sm font-medium text-slate-100 transition hover:bg-slate-900"
              >
                {redacted ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                {redacted ? "Redaction enabled" : "Raw evidence visible"}
              </button>
              <button
                type="button"
                onClick={() => activePacket && exportPacket(activePacket, redacted)}
                disabled={!activePacket}
                className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border border-white/10 bg-slate-950/45 px-3 text-sm font-medium text-slate-100 transition hover:bg-slate-900 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Download className="h-4 w-4" />
                Export packet
              </button>
            </div>
            <div className="mt-4 rounded-lg border border-emerald-400/25 bg-emerald-500/10 p-3">
              <div className="flex items-start gap-2">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
                <p className="text-sm font-medium leading-6 text-emerald-100">
                  Emails, account IDs, ARNs, access keys, and sensitive repo names are redacted by default.
                </p>
              </div>
            </div>
          </section>

          <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
            <SectionHeader icon={<Layers3 className="h-5 w-5" />} eyebrow="Live sources" title="Demo Readiness" />
            <div className="mt-4 space-y-3">
              {[
                "GitHub and AWS evidence runs through Sola MCP.",
                "Demo mode remains available if a live source is unavailable.",
                "Fix tasks are generated from real exception rows.",
              ].map((item) => (
                <div key={item} className="flex gap-2 text-sm font-medium text-slate-300">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
                  <span>{item}</span>
                </div>
              ))}
            </div>
          </section>
        </aside>

        <section className="min-w-0 space-y-5">
          <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-normal text-slate-400">Current run</p>
                <h2 className="mt-1 text-xl font-semibold text-white">Production access evidence packet</h2>
                <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-300">
                  A compact workspace for collecting live Sola-backed proof, reviewing exceptions, and exporting a
                  redacted packet for auditors or judges.
                </p>
              </div>
              <div className="flex items-center gap-2 rounded-lg border border-white/10 bg-slate-950/45 px-3 py-2 text-xs font-medium text-slate-300">
                <Activity className="h-4 w-4 text-emerald-300" />
                {activePacket ? `${activePacket.mode.toUpperCase()} mode` : "Ready"}
              </div>
            </div>
            <div className="mt-5 grid gap-3 md:grid-cols-4">
              <MetricCard label="Packet status" value={packetStatus} hint={activePacket ? "Export enabled" : "Awaiting run"} tone="blue" />
              <MetricCard label="Controls" value={activePacket?.checks.length ?? 14} hint={`${passedChecks} passing`} tone="neutral" />
              <MetricCard label="Exceptions" value={failedChecks} hint={activePacket ? "Needs review" : "None yet"} tone={failedChecks > 0 ? "bad" : "neutral"} />
              <MetricCard label="Evidence rows" value={activePacket?.evidenceRows.length ?? 0} hint={redacted ? "Redacted view" : "Raw view"} tone="good" />
            </div>
          </section>

          {isRunning ? <LoadingState /> : null}

          {!activePacket && !isRunning ? (
            <EmptyState />
          ) : activePacket ? (
            <>
              <SourceMap packet={activePacket} />

              <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <p className="text-[11px] font-semibold uppercase tracking-normal text-slate-400">Run summary</p>
                    <h2 className="mt-1 text-lg font-semibold text-white">Evidence Run</h2>
                    <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-300">{activePacket.summary}</p>
                  </div>
                  <span className="inline-flex h-7 items-center gap-2 rounded-md border border-red-400/25 bg-red-500/10 px-3 text-xs font-medium text-red-300">
                    <ShieldAlert className="h-4 w-4" />
                    {activePacket.findings.length} findings
                  </span>
                </div>
                <div className="mt-5 grid gap-3 xl:grid-cols-2">
                  {activePacket.checks.map((check) => (
                    <article key={check.id} className="rounded-lg border border-white/10 bg-slate-950/45 p-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0">
                          <h3 className="font-semibold text-white">{check.title}</h3>
                          <p className="mt-1 text-sm leading-6 text-slate-300">{check.description}</p>
                        </div>
                        <StatusPill status={check.status} />
                      </div>
                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        {check.sourceSystems.map((source) => (
                          <SourceBadge key={source} source={source} />
                        ))}
                        <span className="inline-flex h-7 min-w-0 items-center gap-1 rounded-md border border-white/10 bg-slate-900/80 px-2.5 text-xs font-medium text-slate-300">
                          <KeyRound className="h-3.5 w-3.5 shrink-0" />
                          <span className="truncate">{check.solaQueryName}</span>
                        </span>
                      </div>
                    </article>
                  ))}
                </div>
              </section>

              <section>
                <SectionHeader
                  icon={<Zap className="h-5 w-5" />}
                  eyebrow="Prioritized exceptions"
                  title="Live Findings"
                  action={
                    <span className="rounded-md border border-white/10 bg-[#1b2130] px-3 py-1.5 text-xs font-medium text-slate-300">
                      {activePacket.findings.length} total
                    </span>
                  }
                />
                <div className="mt-4 grid gap-4 lg:grid-cols-2">
                  {activePacket.findings.map((finding) => (
                    <FindingPanel key={finding.id} finding={finding} />
                  ))}
                </div>
              </section>

              <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
                <SectionHeader
                  icon={<ClipboardCheck className="h-5 w-5" />}
                  eyebrow="Auditor view"
                  title="Evidence Packet"
                  action={
                    <span className="text-xs font-medium text-slate-400">
                      Generated {new Date(activePacket.generatedAt).toLocaleString()}
                    </span>
                  }
                />
                <p className="mt-3 text-sm leading-6 text-slate-300">
                  Exact rows used to justify each pass/fail decision. The displayed fields follow the current redaction setting.
                </p>
                <div className="mt-4 grid gap-3">
                  {activePacket.evidenceRows.map((row) => (
                    <EvidenceRowView key={row.id} row={row} redacted={redacted} />
                  ))}
                </div>
              </section>

              <section className="rounded-lg border border-white/10 bg-[#1b2130] p-5 shadow-panel">
                <SectionHeader
                  icon={<ArrowRight className="h-5 w-5" />}
                  eyebrow="Remediation"
                  title="Fix Queue"
                  action={
                    <span className="rounded-md border border-white/10 bg-slate-950/45 px-3 py-1.5 text-xs font-medium text-slate-300">
                      Export-ready actions
                    </span>
                  }
                />
                <div className="mt-5 grid gap-3 lg:grid-cols-2">
                  {activePacket.remediationTasks.map((task) => (
                    <article key={task.id} className="rounded-lg border border-white/10 bg-slate-950/45 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <SourceBadge source={task.system} />
                        <span className="rounded-md border border-red-400/25 bg-red-500/10 px-2.5 py-1 text-xs font-medium text-red-300">
                          {task.due}
                        </span>
                      </div>
                      <h3 className="mt-3 text-sm font-semibold text-white">{task.owner}</h3>
                      <p className="mt-2 text-sm leading-6 text-slate-300">{task.action}</p>
                      <div className="mt-3 flex items-start gap-2 rounded-md border border-white/10 bg-slate-950 p-3 text-white">
                        <TerminalSquare className="mt-0.5 h-4 w-4 shrink-0 text-slate-300" />
                        <code className="block min-w-0 overflow-x-auto text-xs font-medium">{task.dryRunCommand}</code>
                      </div>
                    </article>
                  ))}
                </div>
              </section>
            </>
          ) : null}
        </section>
      </div>
    </main>
  );
}
