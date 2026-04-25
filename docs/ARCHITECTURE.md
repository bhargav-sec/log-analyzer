# Architecture

## Goal

A single-page web tool where a security analyst pastes or uploads a log file and receives an AI-generated triage on the same page. No installation, no terminal, no backend services to manage.

## High-level diagram

User browser
        |
        | HTTPS POST /api/analyze (mode: analyze | qa)
        v
Vercel Edge (Next.js page)
        |
        | server-side fetch
        v
Vercel Serverless Function (Node.js runtime)
        |
        +--> Groq API (primary, Llama 3.3 70B, JSON mode)
        |
        +--> Gemini API (fallback, Gemini 1.5 Flash, JSON mode)

## Request flow (analyze mode)

1. User pastes log content, drops a file, or picks a sample on the home page.
2. User clicks Analyze. The browser POSTs the log content as JSON to the /api/analyze route on the same origin with mode set to "analyze".
3. The serverless function truncates input to 60,000 characters to stay within model context limits.
4. The function calls Groq first with a strict JSON-schema system prompt and response_format set to json_object.
5. If Groq returns a non-2xx status or non-parseable JSON, the function automatically retries against Gemini using responseMimeType application/json.
6. The returned JSON is normalized in code (every field is type-checked and bounded) before being sent to the browser.
7. The browser computes the overall severity verdict, renders the IOC panels, threat cards, and an annotated log view with severity-colored line highlighting.

## Request flow (qa mode)

1. After an analysis, the user types a follow-up question in the Q and A box.
2. The browser POSTs to /api/analyze with mode set to "qa", plus the original logs, the prior analysis JSON, and the new question.
3. The function calls the model in plain-text mode (no JSON requirement) with the original logs and prior analysis as context.
4. The textual answer is returned and rendered as a Q and A history entry on the page.

## Response schema (analyze mode)

The frontend assumes this shape after normalize():

  summary: string
  threats: array of { name, severity, evidence, plain_explanation }
  iocs: { ips, users, domains, hashes, ports, event_ids } (each an array of strings)
  flagged_lines: array of { line_number (1-indexed), severity, reason }
  recommended_actions: array of strings
  confidence: number 0..1

severity is one of: low, medium, high, critical.

## Why two providers

Free tiers rate-limit aggressively. A single provider produces visible failures during demos. The fallback layer means a 429 or transient 5xx from Groq does not break the user experience. The fallback is also useful insurance against one provider changing API behavior.

## Why no database

The product brief was a single-shot analysis tool, not a SIEM. Adding a database would require user accounts, retention policy, and PII handling for log content that may contain sensitive data. Keeping the tool stateless avoids all of that and keeps hosting on the free tier.

## Why serverless

The API route is bursty by nature: it sits idle until a user clicks the button, then needs about five seconds of compute. Serverless functions are billed per invocation rather than per uptime hour, which makes the free tier fit the workload exactly.

## Frontend rendering layers

- Summary panel with confidence and provider attribution
- Verdict banner: overall severity computed client-side from the worst threat
- Severity counters: per-level counts (critical/high/medium/low)
- Filter bar: client-side scope filter applied to threats and flagged lines together
- IOC panel: grouped chips for IPs, ports, event IDs, users, domains, hashes
- Threat cards: severity badge, name, plain-English explanation, evidence
- Annotated log: original input rendered with line numbers and severity-colored backgrounds on flagged lines
- Recommended actions: ordered list
- Follow-up Q and A: input plus running history of asked questions and AI answers
- Export: Copy JSON and Download Markdown buttons

## Deployment

The repo is connected to Vercel via GitHub. Every push to main triggers an automatic build and deploy. There is no separate CI/CD configuration to maintain.
