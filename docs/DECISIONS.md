# Design decisions

A short record of the tradeoffs considered during the build.

## Frontend framework: Next.js over plain React

Next.js gives me page routing, an API route in the same project, and a one-click deploy on Vercel. With plain React I would have needed a separate backend project. The bundle-size cost is acceptable for a tool of this size.

## Styling: Tailwind over a component library

Tailwind keeps the styling in the same file as the markup, which made it faster to iterate the layout. I avoided shadcn or MUI because I did not need a design system, only a single page.

## Hosting: Vercel over Cloudflare Pages

Both would have worked. Vercel was chosen because Next.js is a Vercel product, so the runtime configuration (serverless function timeout, environment variables, automatic redeploy) requires zero setup.

## AI provider strategy: Groq primary, Gemini fallback

Groq was chosen as primary because its inference latency on Llama 3.3 70B is unusually low, which keeps the analyze button responsive. Gemini Flash was chosen as fallback because its free tier is generous and its JSON mode is reliable. Switching providers required no schema changes thanks to the normalize() function.

## JSON contract over freeform text

The model is forced to return a strict JSON shape. This is enforced two ways: a system prompt that describes the schema and forbids prose, and the provider native JSON mode (response_format on Groq, responseMimeType on Gemini). The frontend never has to parse natural language.

## Truncation at 60,000 characters

Real-world log files can be megabytes. Sending the full file blows past context limits and burns money on the paid tier. Truncation keeps responses fast and free, with an explicit notice that input was cut.

## No authentication

The product brief said "shareable URL." Adding auth would have meant choosing an identity provider, building login screens, and managing sessions. Out of scope for the first release. If usage grows, the next step is Vercel Password Protection or a Supabase auth layer.

## No persistence

Analyses are not saved. This is intentional: log content can contain credentials, internal hostnames, customer data. Storing it would create a compliance surface I did not want to own. The Copy JSON and Download Markdown buttons let the user persist the result themselves if they want.

## Things I would revisit

- Streaming responses so the user sees the summary appear word-by-word rather than waiting for the full JSON.
- A small client-side cache so refreshing the page does not clear an analysis the user is still reading.
- Per-IP rate limiting at the API route to prevent quota exhaustion if the URL is shared widely.
