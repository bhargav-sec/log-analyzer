# Log Analyzer

An AI-powered log analysis tool that runs entirely in the browser. Paste any log file (syslog, JSON, CloudTrail, nginx, Windows events, anything) and get a severity verdict, plain-English summary, detected threats with per-line highlighting in the original log, extracted indicators of compromise, recommended actions, and a follow-up Q and A box, all on a single page.

Live demo: https://log-analyzer-eta-nine.vercel.app

## Documentation

- [Architecture](docs/ARCHITECTURE.md) - request flow, response schema, why this stack
- [Design decisions](docs/DECISIONS.md) - tradeoffs and what I would revisit
- [Interview talking points](docs/INTERVIEW.md) - anticipated questions and answers

## Features

- Paste, drop, or upload log files up to 2 MB (.log, .txt, .json, .csv)
- One-click sample logs: SSH brute-force, AWS CloudTrail, nginx scan
- AI analysis with Groq (Llama 3.3 70B) primary and Gemini 1.5 Flash fallback
- Severity verdict banner with per-level counters (critical, high, medium, low)
- Severity filter (All, Critical, High plus, Medium plus) that scopes threats and highlighted lines together
- Indicators of compromise grouped by IPs, ports, event IDs, users, domains, hashes
- Per-threat plain-English explanation alongside the technical evidence
- Annotated log view: original input with line numbers and severity-colored backgrounds on flagged lines
- Follow-up Q and A in plain English, no need to re-paste logs
- Export results as JSON or download as Markdown
- Zero infrastructure: no database, no daemons, runs serverlessly on Vercel free tier

## How it works

The frontend is a single Next.js page. User input is sent to a Vercel serverless function that calls Groq first with strict JSON mode, and falls back to Gemini if Groq fails. The model returns a structured response covering summary, threats, IOCs, flagged lines, and recommended actions. API keys live only in Vercel environment variables and are never exposed to the browser.

## Stack

- Next.js 14 with App Router and Tailwind CSS for the frontend
- Vercel serverless function with Node.js runtime for the API route
- Groq API plus Llama 3.3 70B as the primary AI provider
- Google Gemini 1.5 Flash as automatic fallback
- Vercel free tier for hosting, auto-deploys on git push

## Run locally

You need Node.js 18 or newer, a free Groq key from console.groq.com, and a free Gemini key from aistudio.google.com.

Clone the repo, install dependencies, copy the env file, paste your keys, and run npm run dev. The app will be at localhost port 3000.

## Deploy your own copy

1. Fork this repo on GitHub
2. Sign in to vercel.com with GitHub
3. Click Add New, then Project, import your fork
4. Add environment variables GROQ_API_KEY and GEMINI_API_KEY
5. Click Deploy

Every git push to main triggers an automatic redeploy.

## Limitations

- 2 MB file upload limit
- 60,000 character truncation before the AI call
- No persistence, analyses live only in the browser tab
- No authentication, anyone with the URL can use it
- 30-second serverless function timeout

## License

MIT
