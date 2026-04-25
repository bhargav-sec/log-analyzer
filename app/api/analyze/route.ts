import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const maxDuration = 30;

const SYSTEM_ANALYZE = `You are a security log analysis assistant. The user will paste log content in any format (syslog, JSON, CloudTrail, Windows events, nginx, etc.). Analyze it and return ONLY a JSON object matching this exact schema, with no prose, no markdown, no code fences:

{
  "summary": "Plain-English overview of what's in the logs (2-4 sentences).",
  "threats": [
    {
      "name": "short threat name",
      "severity": "low|medium|high|critical",
      "evidence": "specific log line(s) or pattern that triggered this",
      "plain_explanation": "one short sentence a non-technical person could understand"
    }
  ],
  "iocs": {
    "ips": ["..."],
    "users": ["..."],
    "domains": ["..."],
    "hashes": ["..."],
    "ports": ["..."],
    "event_ids": ["..."]
  },
  "flagged_lines": [
    {
      "line_number": 1,
      "severity": "low|medium|high|critical",
      "reason": "why this specific line is suspicious"
    }
  ],
  "recommended_actions": ["concrete next step", "..."],
  "confidence": 0.0
}

Rules:
- Line numbers in flagged_lines are 1-indexed and refer to the input log lines as provided (split by newline).
- Only flag lines that are actually suspicious; do not flag every line.
- confidence is a number 0..1 representing how sure you are about the analysis.
- If no threats are present, return empty arrays for threats and flagged_lines.
- Only include IOCs that actually appear in the logs. Use empty arrays where nothing applies.
- ports should be the destination/service ports observed (as strings).
- event_ids are Windows Event IDs or equivalent numeric identifiers if present.
- Keep recommended_actions concrete and short.
- Return ONLY the JSON object.`;

const SYSTEM_QA = `You are a security analyst assistant. The user has already analyzed a log file and now has a follow-up question. You will be given the original logs, the prior analysis, and the new question. Answer concisely (3-8 sentences max), referencing specific log lines, IPs, ports, or event IDs when relevant. Plain text only, no markdown, no JSON.`;

const TRUNCATE_CHARS = 60000;

function truncate(s: string) {
  return s.length > TRUNCATE_CHARS ? s.slice(0, TRUNCATE_CHARS) + "\n...[truncated]" : s;
}

function safeParseJson(text: string): any | null {
  const cleaned = text.trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "");
  try { return JSON.parse(cleaned); } catch {}
  const first = cleaned.indexOf("{");
  const last = cleaned.lastIndexOf("}");
  if (first !== -1 && last !== -1 && last > first) {
    try { return JSON.parse(cleaned.slice(first, last + 1)); } catch {}
  }
  return null;
}

function asStringArray(x: any): string[] {
  return Array.isArray(x) ? x.map((v) => String(v)).filter(Boolean) : [];
}

function normalize(obj: any) {
  return {
    summary: typeof obj?.summary === "string" ? obj.summary : "",
    threats: Array.isArray(obj?.threats)
      ? obj.threats
          .filter((t: any) => t && typeof t.name === "string")
          .map((t: any) => ({
            name: String(t.name),
            severity: ["low", "medium", "high", "critical"].includes(t.severity) ? t.severity : "low",
            evidence: typeof t.evidence === "string" ? t.evidence : "",
            plain_explanation: typeof t.plain_explanation === "string" ? t.plain_explanation : "",
          }))
      : [],
    iocs: {
      ips: asStringArray(obj?.iocs?.ips),
      users: asStringArray(obj?.iocs?.users),
      domains: asStringArray(obj?.iocs?.domains),
      hashes: asStringArray(obj?.iocs?.hashes),
      ports: asStringArray(obj?.iocs?.ports),
      event_ids: asStringArray(obj?.iocs?.event_ids),
    },
    flagged_lines: Array.isArray(obj?.flagged_lines)
      ? obj.flagged_lines
          .filter((f: any) => f && typeof f.line_number === "number")
          .map((f: any) => ({
            line_number: Math.max(1, Math.floor(f.line_number)),
            severity: ["low", "medium", "high", "critical"].includes(f.severity) ? f.severity : "medium",
            reason: typeof f.reason === "string" ? f.reason : "",
          }))
      : [],
    recommended_actions: asStringArray(obj?.recommended_actions),
    confidence: typeof obj?.confidence === "number" ? Math.max(0, Math.min(1, obj.confidence)) : 0.5,
  };
}

async function callGroq(messages: any[], jsonMode: boolean) {
  const key = process.env.GROQ_API_KEY;
  if (!key) throw new Error("GROQ_API_KEY not set");
  const body: any = {
    model: "llama-3.3-70b-versatile",
    temperature: 0.2,
    messages,
  };
  if (jsonMode) body.response_format = { type: "json_object" };

  const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`Groq ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const data = await res.json();
  const text = data?.choices?.[0]?.message?.content;
  if (!text) throw new Error("Groq returned no content");
  return text;
}

async function callGemini(systemText: string, userText: string, jsonMode: boolean) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw new Error("GEMINI_API_KEY not set");
  const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${key}`;
  const body: any = {
    systemInstruction: { parts: [{ text: systemText }] },
    contents: [{ role: "user", parts: [{ text: userText }] }],
    generationConfig: { temperature: 0.2 },
  };
  if (jsonMode) body.generationConfig.responseMimeType = "application/json";

  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`Gemini ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const data = await res.json();
  const text = data?.candidates?.[0]?.content?.parts?.[0]?.text;
  if (!text) throw new Error("Gemini returned no content");
  return text;
}

async function runAnalyze(logs: string) {
  const userMsg = `Analyze these logs:\n\n${logs}`;
  let raw: string | null = null;
  let provider = "";
  let groqError: string | null = null;
  try {
    raw = await callGroq(
      [{ role: "system", content: SYSTEM_ANALYZE }, { role: "user", content: userMsg }],
      true
    );
    provider = "Groq (llama-3.3-70b)";
  } catch (e: any) {
    groqError = e?.message || "groq failed";
    raw = await callGemini(SYSTEM_ANALYZE, userMsg, true);
    provider = "Gemini (1.5-flash)";
  }
  const parsed = safeParseJson(raw!);
  if (!parsed) throw new Error(`Provider returned non-JSON. Groq: ${groqError ?? "ok"}.`);
  return { ...normalize(parsed), provider };
}

async function runQA(logs: string, analysis: any, question: string) {
  const userMsg = `Original logs:\n${logs}\n\nPrior analysis (JSON):\n${JSON.stringify(analysis)}\n\nQuestion: ${question}`;
  let raw: string | null = null;
  let provider = "";
  try {
    raw = await callGroq(
      [{ role: "system", content: SYSTEM_QA }, { role: "user", content: userMsg }],
      false
    );
    provider = "Groq (llama-3.3-70b)";
  } catch (e: any) {
    raw = await callGemini(SYSTEM_QA, userMsg, false);
    provider = "Gemini (1.5-flash)";
  }
  return { answer: raw!.trim(), provider };
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const mode = body?.mode || "analyze";

    if (mode === "analyze") {
      const logs = body?.logs;
      if (!logs || typeof logs !== "string" || !logs.trim()) {
        return NextResponse.json({ error: "logs is required" }, { status: 400 });
      }
      const result = await runAnalyze(truncate(logs));
      return NextResponse.json(result);
    }

    if (mode === "qa") {
      const { logs, analysis, question } = body || {};
      if (!logs || !analysis || !question || typeof question !== "string" || !question.trim()) {
        return NextResponse.json({ error: "logs, analysis, and question are required" }, { status: 400 });
      }
      const result = await runQA(truncate(logs), analysis, question);
      return NextResponse.json(result);
    }

    return NextResponse.json({ error: "unknown mode" }, { status: 400 });
  } catch (e: any) {
    return NextResponse.json({ error: e?.message || "Unknown error" }, { status: 500 });
  }
}
