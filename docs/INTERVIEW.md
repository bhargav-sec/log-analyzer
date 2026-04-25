# Interview talking points

Questions I expect, and the answers I would give.

## What does this project do, in one sentence

A web tool that lets a security analyst paste or upload any log file and get an AI-generated triage in five seconds: a severity verdict, summary, threats with plain-English explanations, indicators of compromise grouped by type, the original log with malicious lines highlighted, and recommended actions.

## Why did you build it

To compress the first ten minutes of incident triage into a single click. An analyst staring at an unfamiliar log format normally spends time figuring out what they are looking at before they can act. Putting that pattern recognition into an LLM moves the analyst straight to the decision. The line-by-line highlighting also lets the analyst verify the AI's reasoning instead of having to trust it blindly.

## What is the stack and why

Next.js 14 plus Tailwind on the frontend, a single Vercel serverless function on the backend, Groq with a Gemini fallback for the AI. The whole thing fits in two files of real logic: app/page.tsx for the UI and app/api/analyze/route.ts for the AI calls. The constraint was zero infrastructure, which ruled out databases, queues, and VMs.

## Walk me through what happens when I click Analyze

The browser sends a POST to /api/analyze with the log content. The serverless function truncates to 60,000 characters and sends a strict JSON-schema prompt to Groq with response_format set to json_object. If Groq fails, the function falls back to Gemini with responseMimeType application/json. The returned JSON is parsed, every field is type-checked and bounded by a normalize() function, and the result is returned to the browser. The frontend then renders six panels: summary, verdict banner, IOC chips, threat cards, the annotated log, and recommended actions.

## Why two AI providers

Free-tier rate limits. A single provider produces visible failures during a demo. The fallback layer means a 429 from Groq does not break the user experience. It also future-proofs against one provider changing API behavior. The fallback is automatic and transparent: the UI shows which provider answered.

## How do you keep API keys secure

The keys are set as Vercel environment variables and only read inside the serverless function. They never ship in the browser bundle. The frontend cannot make a call without going through my server route, which is the only place the keys live.

## What if the AI returns invalid JSON

Three layers of defense. First, a system prompt that forbids prose and code fences. Second, native JSON mode on both providers. Third, a safeParseJson function that strips code fences if present and falls back to extracting the first balanced brace pair. After parsing, every field is type-checked and bounded by the normalize() function before being sent to the browser. If all three layers fail, the user sees an error message rather than a crash.

## How does the line-highlighting work

The model returns a flagged_lines array with 1-indexed line numbers, per-line severity, and a one-sentence reason for each flag. The frontend splits the original input on newlines, builds a map from line number to flag metadata, and renders each line in a numbered list with severity-colored backgrounds where flags exist. The same severity scale (low/medium/high/critical) drives the threat badges, the line backgrounds, the verdict banner, and the filter buttons, so colors mean the same thing everywhere.

## How does the severity verdict get computed

It is computed entirely client-side. After the analysis returns, a useMemo finds the worst severity across all threats using a numeric ranking (low=1, medium=2, high=3, critical=4). That worst level becomes the verdict shown in the banner. Counts of each level are also computed for the per-severity counters. Doing it client-side means I do not pay a token cost for the model to compute something I can do in JavaScript.

## How does the filter work

Four modes: All, Critical, High plus, Medium plus. The filter is a single piece of state at the Results component. A passesFilter helper applies the same rule to both the threats list and the flagged_lines used by the annotated log, so flipping the filter scopes both panels at once. The IOC panel is intentionally unfiltered because indicators do not have a per-item severity in this schema.

## What about the follow-up Q and A

It uses the same /api/analyze endpoint with mode set to "qa". The body includes the original logs, the prior analysis JSON, and the question. The model is given a different system prompt that asks for plain prose (not JSON) and scopes the answer to the provided context. The Q and A history is held in component state and rendered above the input, and any answers are also included in the Markdown export.

## What are IOCs and which types do you extract

Indicators of compromise: artifacts that suggest malicious activity. The schema covers six types: IPs, users, domains, hashes, ports, and event IDs. The IOC panel groups them by type with chips, each chip selectable. Ports and event IDs were added later because analysts asked for them: a port distinguishes a brute-force on SSH from one on RDP, and Windows event IDs give immediate context like 4625 for failed logon.

## How would you scale this

Three directions, in priority order. Add per-IP rate limiting at the API route using Vercel KV or Upstash Redis. Add streaming responses so the analysis appears progressively. Add persistence with Supabase if users start asking for history, with explicit retention policy and PII handling.

## What would you change if you did it again

Stream the response from the model to the browser instead of waiting for the full JSON. The five-second wait is the weakest part of the UX. Streaming would let the summary appear within a second. The downside is that JSON streaming is harder to validate mid-stream, so it might require switching the contract to NDJSON or sending fields in stages.

## How does this become a real SIEM

Three additions: an ingest endpoint that accepts logs from agents or webhooks, a database (Supabase Postgres) holding parsed events with a time-series schema, and a dashboard page with charts and alert rules. The current paste-and-analyze flow becomes one tool inside that bigger product. The AI logic in route.ts is reusable as-is. I scoped the SIEM out of the first release deliberately because it would have required a database, auth, and retention policies that the brief did not call for.

## What is hard about analyzing logs with AI

Three things. Format diversity: the same threat looks different in CloudTrail, syslog, and Windows events, so the prompt has to be format-agnostic. False confidence: LLMs will happily hallucinate IOCs that did not appear in the input, which is why the prompt explicitly says only include IOCs that actually appear and the normalize() function validates types. Context limits: real log files exceed model context, which is why I truncate.

## How do you handle a log file that is too big

I truncate at 60,000 characters server-side before sending to the model. The truncation marker is included in the input so the model knows the data was cut. For files larger than 2 MB the upload is rejected client-side with a message asking the user to trim down. A future version would chunk the input, analyze each chunk, and merge findings, but that requires a deduplication step on IOCs and threats that I did not build for the first release.

## What did you learn

That the constraint of "no database, no backend services" forces simpler designs than I default to. The instinct is to add a queue, a worker, a cache. Removing all of that made the project deployable in 30 minutes and shareable as a single URL, which mattered more than any of the things I gave up. The flagged_lines and verdict banner additions later showed that you can keep adding meaningful value to the same stateless architecture without ever introducing infrastructure.
