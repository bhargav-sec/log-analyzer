"use client";

import { useState } from "react";

type Threat = { name: string; severity: "low" | "medium" | "high" | "critical"; evidence: string };
type IOCs = { ips: string[]; users: string[]; domains: string[]; hashes: string[] };
type Analysis = {
  summary: string;
  threats: Threat[];
  iocs: IOCs;
  recommended_actions: string[];
  confidence: number;
  provider: string;
};

const SEVERITY_STYLES: Record<Threat["severity"], string> = {
  low: "bg-green-900/40 text-green-300 border-green-700",
  medium: "bg-yellow-900/40 text-yellow-300 border-yellow-700",
  high: "bg-orange-900/40 text-orange-300 border-orange-700",
  critical: "bg-red-900/40 text-red-300 border-red-700",
};

export default function Page() {
  const [logs, setLogs] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<Analysis | null>(null);

  async function analyze() {
    setError(null);
    setResult(null);
    if (!logs.trim()) {
      setError("Paste some log content first.");
      return;
    }
    setLoading(true);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ logs }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Analysis failed");
      setResult(data as Analysis);
    } catch (e: any) {
      setError(e.message || "Something went wrong");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="max-w-5xl mx-auto px-6 py-10">
      <header className="mb-8">
        <h1 className="text-3xl font-semibold">Log Analyzer</h1>
        <p className="text-slate-400 mt-1">
          Paste logs in any format. AI returns a summary, threats, IOCs, and recommended actions.
        </p>
      </header>

      <section className="space-y-3">
        <label className="block text-sm text-slate-300">Log content</label>
        <textarea
          value={logs}
          onChange={(e) => setLogs(e.target.value)}
          placeholder="Paste syslog, JSON, CloudTrail, nginx, Windows events, anything..."
          className="w-full h-64 p-4 rounded-lg bg-slate-900 border border-slate-700 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
        />
        <div className="flex items-center gap-3">
          <button
            onClick={analyze}
            disabled={loading}
            className="px-5 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:bg-slate-700 disabled:cursor-not-allowed font-medium"
          >
            {loading ? "Analyzing..." : "Analyze with AI"}
          </button>
          {error && <span className="text-red-400 text-sm">{error}</span>}
        </div>
      </section>

      {result && (
        <section className="mt-10 space-y-6">
          <div className="p-5 rounded-lg bg-slate-900/60 border border-slate-800">
            <div className="flex items-center justify-between mb-2">
              <h2 className="text-lg font-semibold">Summary</h2>
              <span className="text-xs text-slate-400">
                via {result.provider} · confidence {Math.round(result.confidence * 100)}%
              </span>
            </div>
            <p className="text-slate-200 leading-relaxed">{result.summary}</p>
          </div>

          <div className="p-5 rounded-lg bg-slate-900/60 border border-slate-800">
            <h2 className="text-lg font-semibold mb-3">Detected threats</h2>
            {result.threats.length === 0 ? (
              <p className="text-slate-400 text-sm">No threats detected.</p>
            ) : (
              <ul className="space-y-3">
                {result.threats.map((t, i) => (
                  <li key={i} className="border border-slate-800 rounded-md p-3">
                    <div className="flex items-center gap-2 mb-1">
                      <span className={`text-xs px-2 py-0.5 rounded border ${SEVERITY_STYLES[t.severity]}`}>
                        {t.severity.toUpperCase()}
                      </span>
                      <span className="font-medium">{t.name}</span>
                    </div>
                    <p className="text-sm text-slate-300">{t.evidence}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="grid md:grid-cols-2 gap-6">
            <div className="p-5 rounded-lg bg-slate-900/60 border border-slate-800">
              <h2 className="text-lg font-semibold mb-3">Indicators of compromise</h2>
              <IOCList label="IPs" items={result.iocs.ips} />
              <IOCList label="Users" items={result.iocs.users} />
              <IOCList label="Domains" items={result.iocs.domains} />
              <IOCList label="Hashes" items={result.iocs.hashes} />
            </div>

            <div className="p-5 rounded-lg bg-slate-900/60 border border-slate-800">
              <h2 className="text-lg font-semibold mb-3">Recommended actions</h2>
              {result.recommended_actions.length === 0 ? (
                <p className="text-slate-400 text-sm">No actions recommended.</p>
              ) : (
                <ol className="list-decimal list-inside space-y-1.5 text-slate-200 text-sm">
                  {result.recommended_actions.map((a, i) => (
                    <li key={i}>{a}</li>
                  ))}
                </ol>
              )}
            </div>
          </div>
        </section>
      )}
    </main>
  );
}

function IOCList({ label, items }: { label: string; items: string[] }) {
  return (
    <div className="mb-3 last:mb-0">
      <div className="text-xs uppercase tracking-wider text-slate-400 mb-1">{label}</div>
      {items && items.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {items.map((x, i) => (
            <code key={i} className="text-xs px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-200">
              {x}
            </code>
          ))}
        </div>
      ) : (
        <div className="text-xs text-slate-500">none</div>
      )}
    </div>
  );
}
