# Architecture

## Goal

A single-page web tool where a security analyst pastes or uploads a log file and receives an AI-generated analysis on the same page. No installation, no terminal, no backend services to manage.

## High-level diagram

User browser
        |
        | HTTPS POST /api/analyze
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

## Request flow

1. User pastes log content or drops a file into the textarea on the home page.
2. User clicks Analyze. The browser POSTs the log content as JSON to the /api/analyze route on the same origin.
3. The serverless function truncates input to 60,000 characters to stay within model context limits.
4. The function calls Groq first with a strict JSON-schema system prompt and response_format set to json_object.
5. If Groq returns a non-2xx status or non-parseable JSON, the function automatically retries against Gemini using responseMimeType application/json.
6. The returned JSON is normalized in code (every field is type-checked and bounded) before being sent to the browser.
7. The browser renders the result into severity-colored badges, IOC chips, and a recommended-actions list.

## Why two providers

Free tiers rate-limit aggressively. A single provider produces visible failures during demos. The fallback layer means a 429 or transient 5xx from Groq does not break the user experience. The fallback is also useful insurance against one provider changing API behavior.

## Why no database

The product brief was a single-shot analysis tool, not a SIEM. Adding a database would require user accounts, retention policy, and PII handling for log content that may contain sensitive data. Keeping the tool stateless avoids all of that and keeps hosting on the free tier.

## Why serverless

The API route is bursty by nature: it sits idle until a user clicks the button, then needs ~5 seconds of compute. Serverless functions are billed per invocation rather than per uptime hour, which makes the free tier fit the workload exactly.

## Deployment

The repo is connected to Vercel via GitHub. Every push to main triggers an automatic build and deploy. There is no separate CI/CD configuration to maintain.
