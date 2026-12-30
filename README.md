# edge-webhook-verify

Zero-dependency TypeScript library for verifying cryptographic webhook signatures using the standard **Web Crypto API**. Runs identically across **Node.js**, **Cloudflare Workers**, **Deno**, and **Bun**.

## Why?

Every SaaS provider uses a slightly different signing scheme—different headers, timestamp formats, `HMAC-SHA256` vs. `Ed25519`, and replay-window rules. Official SDKs are often heavy and rely on Node-specific `crypto` APIs that break on edge runtimes, pushing teams to roll their own verification code and miss subtle security details like constant-time comparisons, raw-body encoding quirks, or multi-signature rotation windows.

`edge-webhook-verify` provides one lightweight, Web Crypto–native primitive with zero runtime dependencies.

## Features

- **Zero runtime dependencies** — uses only standard `crypto.subtle` and `TextEncoder`
- **Cross-runtime** — Node.js (20+), Cloudflare Workers, Deno, and Bun
- **HMAC-SHA256 & Ed25519** — built-in adapters for Stripe, GitHub, Slack, and Discord plus low-level primitives (`verifyHmacSha256`, `verifyEd25519`, `timingSafeEqual`)
- **Security defaults** — constant-time comparison, strict hex/timestamp parsing, replay-window tolerance, and multi-signature rotation support
- **Raw-body safe** — accepts `string`, `Uint8Array`, or `ArrayBuffer` without mutating byte sequences

## Installation

```bash
npm install edge-webhook-verify
