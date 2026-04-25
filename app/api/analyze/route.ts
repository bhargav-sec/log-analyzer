import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const maxDuration = 30;

const SYSTEM_PROMPT = `You are a security log analysis assistant. The user will paste log content in any format (syslog, JSON, CloudTrail, Windows events, nginx, etc.). Analyze it and return ONLY a JSON object matching this exact schema, with no prose, no markdown, no code fences:

{
  "summary": "Plain-English overview of what's in the logs (2-4 sentences).",
  "threats": [
    { "name": "short threat name", "severity": "low|medium|high|critical", "evidence": "specific log line(s) or pattern that triggered this" }
  ],
  "iocs": {
    "ips": ["..."],
    "users": ["..."],
    "domains": ["..."],
    "hashes": ["..."]
  },
  "recommended_actions": ["concrete next step", "..."],
  "confidence": 0.0
}

Rules:
- confidence is a number 0..1 representing how sure you are about the analysis given the data.
- If no threats are present, return an empty threats array.
- Only include IOCs that actually appear in the logs.
- Keep recommended_actions concrete and short.
- Return ONLY the JSON object.`;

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

function normalize(obj: any) {
  return {
    summary: typeof obj?.summary === "string" ? obj.summary : "",
    threats: Array.isArray(obj?.threats)
      ? obj.threats.filter((t: any) => t && typeof t.name === "string").map((t: any) => ({
          name: String(t.name),
          severity: ["low", "medium", "high", "critical"].includes(t.severity) ? t.severity : "low",
          evidence: typeof t.evidence === "string" ? t.evidence : "",
        }))
      : [],
    iocs: {
      ips: Array.isArray(obj?.iocs?.ips) ? obj.iocs.ips.map(String) : [],
      users: Array.isArray(obj?.iocs?.users) ? obj.iocs.users.map(String) : [],
      domains: Array.isArray(obj?.iocs?.domains) ? obj.iocs.domains.map(String) : [],
      hashes: Array.isArray(obj?.iocs?.hashes) ? obj.iocs.hashes.map(String) : [],
    },
    recommended_actions: Array.isArray(obj?.recommended_actions) ? obj.recommended_actions.map(String) : [],
    confidence: typeof obj?.confidence === "number" ? Math.max(0, Math.min(1, obj.confidence)) : 0.5,
  };
}

async function callGroq(logs: string) {
  const key = process.env.GROQ_API_KEY;
  if (!key) throw new Error("GROQ_API_KEY not set");
  const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
    body: JSON.stringify({
      model: "llama-3.3-70b-versatile",
      temperature: 0.2,
      response_format: { type: "json_object" },
      messages: [
        { role: "system", content: SYSTEM_PROMPT },
        { role: "user", content: `Analyze these logs:\n\n${logs}` },
      ],
    }),
  });
  if (!res.ok) throw new Error(`Groq ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const data = await res.json();
  const text = data?.choices?.[0]?.message?.content;
  if (!text) throw new Error("Groq returned no content");
  const parsed = safeParseJson(text);
  if (!parsed) throw new Error("Groq returned non-JSON");
  return parsed;
}

async function callGemini(logs: string) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) throw new Error("GEMINI_API_KEY not set");
  const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${key}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
      contents: [{ role: "user", parts: [{ text: `Analyze these logs:\n\n${logs}` }] }],
      generationConfig: { temperature: 0.2, responseMimeType: "application/json" },
    }),
  });
  if (!res.ok) throw new Error(`Gemini ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const data = await res.json();
  const text = data?.candidates?.[0]?.content?.parts?.[0]?.text;
  if (!text) throw new Error("Gemini returned no content");
  const parsed = safeParseJson(text);
  if (!parsed) throw new Error("Gemini returned non-JSON");
  return parsed;
}

export async function POST(req: NextRequest) {
  try {
    const { logs } = await req.json();
    if (!logs || typeof logs !== "string" || !logs.trim()) {
      return NextResponse.json({ error: "logs is required" }, { status: 400 });
    }
    const truncated = truncate(logs);
    let raw: any = null;
    let provider = "";
    let groqError: string | null = null;
    try {
      raw = await callGroq(truncated);
      provider = "Groq (llama-3.3-70b)";
    } catch (e: any) {
      groqError = e?.message || "groq failed";
      try {
        raw = await callGemini(truncated);
        provider = "Gemini (1.5-flash)";
      } catch (e2: any) {
        return NextResponse.json(
          { error: `Both providers failed. Groq: ${groqError}. Gemini: ${e2?.message || "unknown"}` },
          { status: 502 }
        );
      }
    }
    return NextResponse.json({ ...normalize(raw), provider });
  } catch (e: any) {
    return NextResponse.json({ error: e?.message || "Unknown error" }, { status: 500 });
  }
}
