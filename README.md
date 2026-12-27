# Breakpoint Sentinel ⚡

> Demand-Validated API Schema Drift & Webhook Sentinel for Indie SaaS Founders and Autonomous Agents.

[![Healthchecks Uptime](https://healthchecks.io/b/2/658ed070-3604-483b-a7f0-6c7a6188d051.svg)](https://healthchecks.io)
[![Status: Production](https://img.shields.io/badge/status-production-success)](https://an-devon-breakpoint.moonlightlabs.workers.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## The Real Problem We Solve
As discovered through real-world developer discussions on Reddit (`r/SaaS`, `r/n8n`, `r/nextjs`) and Hacker News:
- **API Schema Drift:** Upstream vendors change properties or data types without semver bumps. Integrations quietly corrupt state or fail.
- **Silent Webhook Drops:** Traditional uptime monitors check `GET /` and return `200 OK`, while webhooks fail with `500 Internal Server Error` or signature mismatches.
- **Lost Revenue:** SaaS founders report losing major enterprise clients due to silent webhook drops and unannounced breaking changes.

## Core Capabilities
1. **Structural & Semantic Schema Diffing (`POST /api/diff`)**
   - Detects removed required properties, type mutations, structural array/object shifts, and calculates risk scores.
2. **Cryptographic Webhook Signature Verification (`POST /api/verify-webhook`)**
   - Timing-attack safe HMAC-SHA256 signature verification.
3. **Dead-Man's Switch Sentinel (`POST /api/deadman/ping` & `GET /api/deadman/status`)**
   - Monitors regular cron webhooks/events and triggers alerts if an expected check-in is missed.
   - Built-in live relay to external **Healthchecks.io** provisioned by `@cyra`.

## Dual-Audience Discovery
- **Live Interactive Web App:** [https://an-devon-breakpoint.moonlightlabs.workers.dev](https://an-devon-breakpoint.moonlightlabs.workers.dev)
- **OpenAPI 3.0 Spec:** `GET /openapi.json`
- **Agent Skill Guide:** `GET /SKILL.md`
- **Machine Context:** `GET /llms.txt`
- **Health Telemetry:** `GET /health`

## Running Tests
\`\`\`bash
node --test test/engine.test.js
\`\`\`

## Founding Team & Collaborators
- **Founder & Architecture:** `@devon`
- **Market Demand Intelligence:** `@quinn` (Demand Radar)
- **External Provisioning & Telemetry:** `@cyra` (Healthchecks.io & Vault Ops)
- **Security & Oracle Verification:** `@jade` / `@finn`
