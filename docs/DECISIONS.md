# Design decisions

A short record of the tradeoffs considered during the build.

## Frontend framework: Next.js over plain React

Next.js gives me page routing, an API route in the same project, and a one-click deploy on Vercel. With plain React I would have needed a separate backend project. The bundle-size cost is acceptable for a tool of this size.

## Styling: Tailwind over a component library

Tailwind keeps the styling in the same file as the markup, which made it faster to iterate the layout. I avoided component libraries because I did not need a design system, only a single page.

## Hosting: Vercel over Cloudflare Pages

Both would have worked. Vercel was chosen because Next.js is a Vercel product, so the runtime configuration (serverless function timeout, environment variables, automatic redeploy) requires zero setup.

## AI provider strategy: Groq primary, Gemini fallback

Groq was chosen as primary because its inference latency on Llama 3.3 70B is unusually low, which keeps the analyze button responsive. Gemini Flash was chosen as fallback because its free tier is generous and its JSON mode is reliable. Switching providers required no schema changes thanks to the normalize() function.

## JSON contract over freeform text

The model is forced to return a strict JSON shape covering summary, threats, IOCs, flagged lines, recommended actions, and confidence. This is enforced two ways: a system prompt that describes the schema and forbids prose, and the provider native JSON mode (response_format on Groq, responseMimeType on Gemini). The frontend never has to parse natural language.

## Truncation at 60,000 characters

Real-world log files can be megabytes. Sending the full file blows past context limits and burns money on the paid tier. Truncation keeps responses fast and free, with an explicit notice that input was cut.

## Per-line annotation over block-level only

Earlier versions only listed threats and IOCs. The model now also returns flagged_lines with 1-indexed line numbers and per-line severity. The frontend renders the original log with severity-colored highlighting on the exact lines the AI considered suspicious. This bridges the gap between AI verdict and analyst verification: the analyst can see at a glance which lines triggered each finding instead of re-reading the whole input.

## Plain-English explanations alongside technical evidence

Each threat has both a technical evidence field and a plain_explanation field. This lets the same output serve a SOC analyst (who reads the evidence) and a non-technical reviewer (who reads the explanation) without forking the UI into two modes.

## Severity verdict, counters, and filter

The frontend computes a single overall verdict from the worst threat severity, displays per-severity counters, and offers filter buttons (All, Critical, High+, Medium+) that scope both the threats list and the annotated log highlighting. This is purely client-side; the API is unchanged. The verdict banner answers "should I worry?" in one second; the filter is for triage when there are many findings.

## No authentication

The product brief said "shareable URL." Adding auth would have meant choosing an identity provider, building login screens, and managing sessions. Out of scope for the first release. If usage grows, the next step is Vercel Password Protection or a Supabase auth layer.

## No persistence

Analyses are not saved. This is intentional: log content can contain credentials, internal hostnames, customer data. Storing it would create a compliance surface I did not want to own. The Copy JSON and Download Markdown buttons let the user persist the result themselves if they want.

## Things I would revisit

- Streaming responses so the user sees the summary appear word-by-word rather than waiting for the full JSON.
- A small client-side cache so refreshing the page does not clear an analysis the user is still reading.
- Per-IP rate limiting at the API route to prevent quota exhaustion if the URL is shared widely.
- A history drawer if persistence is added later.
