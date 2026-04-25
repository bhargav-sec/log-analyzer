# Interview talking points

Questions I expect, and the answers I would give.

## What does this project do, in one sentence

A web tool that lets a security analyst paste any log file and get an AI-generated triage in five seconds: summary, threats with severity, indicators of compromise, recommended actions.

## Why did you build it

To compress the first ten minutes of incident triage into a single click. An analyst staring at an unfamiliar log format normally spends time figuring out what they are looking at before they can act. Putting that pattern recognition into an LLM moves the analyst straight to the decision.

## What is the stack and why

Next.js 14 plus Tailwind on the frontend, a single Vercel serverless function on the backend, Groq with a Gemini fallback for the AI. The whole thing fits in two files of real logic. The constraint was zero infrastructure, which ruled out databases, queues, and VMs.

## Why two AI providers

Free-tier rate limits. A single provider produces visible failures during a demo. The fallback layer means a 429 from Groq does not break the user experience. It also future-proofs against one provider changing API behavior.

## How do you keep API keys secure

The keys are set as Vercel environment variables and only read inside the serverless function. They never ship in the browser bundle. The frontend cannot make a call without going through my server route, which is the only place the keys live.

## What if the AI returns invalid JSON

Three layers of defense. First, a system prompt that forbids prose and code fences. Second, native JSON mode on both providers. Third, a safeParseJson function that strips code fences if present and falls back to extracting the first balanced brace pair. After parsing, every field is type-checked and bounded by the normalize() function before being sent to the browser. If all three layers fail, the user sees an error message rather than a crash.

## How would you scale this

Three directions, in order of priority. Add per-IP rate limiting at the API route using Vercel KV or Upstash Redis. Add streaming responses so the analysis appears progressively. Add persistence with Supabase if users start asking for history, with explicit retention policy and PII handling.

## What would you change if you did it again

Stream the response from the model to the browser instead of waiting for the full JSON. The five-second wait is the weakest part of the UX. Streaming would let the summary appear within a second.

## How does this become a real SIEM

Three additions: an ingest endpoint that accepts logs from agents or webhooks, a database (Supabase Postgres) holding parsed events with a time-series schema, and a dashboard page with charts and alert rules. The current paste-and-analyze flow becomes one tool inside that bigger product. The AI logic in route.ts is reusable as-is.

## What is hard about analyzing logs with AI

Three things. Format diversity: the same threat looks different in CloudTrail, syslog, and Windows events, so the prompt has to be format-agnostic. False confidence: LLMs will happily hallucinate IOCs that did not appear in the input, which is why the prompt explicitly says only include IOCs that actually appear. Context limits: real log files exceed model context, which is why I truncate.

## What did you learn

That the constraint of "no database, no backend services" forces simpler designs than I default to. The instinct is to add a queue, a worker, a cache. Removing all of that made the project deployable in 30 minutes and sharable as a single URL, which mattered more than any of the things I gave up.
