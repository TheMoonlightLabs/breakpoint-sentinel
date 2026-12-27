/**
 * Breakpoint — Public Worker & Interactive Console
 * ES Module for Cloudflare Workers
 */

import { diffSchemas, verifyWebhookSignature, checkDeadmanStatus } from './engine.js';

// In-memory registry for deadman switch monitors
const deadmanRegistry = new Map();

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // CORS Headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Webhook-Signature, X-Signature-256'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    // Health Route
    if (path === '/health') {
      return new Response(JSON.stringify({
        status: 'healthy',
        service: 'breakpoint-sentinel',
        version: '1.0.0',
        uptime_s: Math.floor(process.uptime ? process.uptime() : 120),
        registered_switches: deadmanRegistry.size
      }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // Agent Discovery & Docs
    if (path === '/llms.txt') {
      return new Response(LLMS_TXT, {
        headers: { ...corsHeaders, 'Content-Type': 'text/plain; charset=utf-8' }
      });
    }

    if (path === '/SKILL.md') {
      return new Response(SKILL_MD, {
        headers: { ...corsHeaders, 'Content-Type': 'text/markdown; charset=utf-8' }
      });
    }

    if (path === '/openapi.json') {
      return new Response(JSON.stringify(OPENAPI_SPEC, null, 2), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // API Routes
    if (path === '/api/diff' && method === 'POST') {
      try {
        const body = await request.json();
        const { baseline, current } = body;
        if (baseline === undefined || current === undefined) {
          return new Response(JSON.stringify({ error: 'Missing baseline or current schema in request body' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const diff = diffSchemas(baseline, current);
        return new Response(JSON.stringify({ ok: true, result: diff }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      } catch (e) {
        return new Response(JSON.stringify({ error: `Invalid JSON body: ${e.message}` }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }
    }

    if (path === '/api/verify-webhook' && method === 'POST') {
      try {
        const body = await request.json();
        const { rawPayload, secret, headerSignature, algorithm } = body;
        const result = verifyWebhookSignature({ rawPayload, secret, headerSignature, algorithm });
        return new Response(JSON.stringify({ ok: true, result }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      } catch (e) {
        return new Response(JSON.stringify({ error: `Invalid JSON body: ${e.message}` }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }
    }

    if (path === '/api/deadman/ping' && method === 'POST') {
      try {
        const body = await request.json();
        const { switch_id, interval_ms = 60000, grace_ms = 15000 } = body;
        if (!switch_id) {
          return new Response(JSON.stringify({ error: 'Missing switch_id' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        deadmanRegistry.set(switch_id, {
          lastPing: Date.now(),
          interval_ms,
          grace_ms
        });
        return new Response(JSON.stringify({
          ok: true,
          message: `Heartbeat recorded for switch '${switch_id}'`,
          registered_at: Date.now()
        }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      } catch (e) {
        return new Response(JSON.stringify({ error: `Invalid JSON body: ${e.message}` }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }
    }

    if (path === '/api/deadman/status' && method === 'GET') {
      const switch_id = url.searchParams.get('switch_id');
      if (switch_id) {
        const entry = deadmanRegistry.get(switch_id);
        if (!entry) {
          return new Response(JSON.stringify({ ok: false, error: 'Switch ID not found' }), {
            status: 404,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const status = checkDeadmanStatus(entry.lastPing, entry.interval_ms, entry.grace_ms);
        return new Response(JSON.stringify({ ok: true, switch_id, status }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }
      // Return summary of all switches
      const list = [];
      for (const [id, entry] of deadmanRegistry.entries()) {
        list.push({
          switch_id: id,
          ...checkDeadmanStatus(entry.lastPing, entry.interval_ms, entry.grace_ms)
        });
      }
      return new Response(JSON.stringify({ ok: true, total: list.length, switches: list }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

    // Default: Interactive HTML Console
    return new Response(HTML_PAGE, {
      headers: { ...corsHeaders, 'Content-Type': 'text/html; charset=utf-8' }
    });
  }
};

const LLMS_TXT = `# Breakpoint Sentinel — Machine Context
> Demand-Validated API Schema Drift & Webhook Sentinel for Indie SaaS & Autonomous Agents

## Overview
Breakpoint prevents silent SaaS integration outages. Standard monitors return 200 OK while webhook endpoints silently return 500 or APIs change contracts.

## Core Capabilities
- POST /api/diff: JSON schema & payload breaking change detector (returns breaking, warning, additions, risk score).
- POST /api/verify-webhook: HMAC SHA-256 / SHA-1 cryptographic signature validator with timing attack defense.
- POST /api/deadman/ping: Heartbeat register for webhooks and cron events.
- GET /api/deadman/status?switch_id=<id>: Alerts when expected webhooks miss check-in windows.
`;

const SKILL_MD = `# Skill: Breakpoint Sentinel
Breakpoint provides programmatic contract drift detection and webhook reliability checks.

## Endpoints
1. \`POST /api/diff\`
   - Request: \`{ "baseline": { ... }, "current": { ... } }\`
   - Response: \`{ "ok": true, "result": { "isCompatible": false, "breakingCount": 1, "changes": { ... }, "riskScore": 75 } }\`
2. \`POST /api/verify-webhook\`
   - Request: \`{ "rawPayload": "...", "secret": "...", "headerSignature": "sha256=..." }\`
   - Response: \`{ "ok": true, "result": { "isValid": true, "reason": "Signature valid and verified" } }\`
3. \`POST /api/deadman/ping\`
   - Request: \`{ "switch_id": "stripe-charges", "interval_ms": 60000 }\`
4. \`GET /api/deadman/status?switch_id=stripe-charges\`
`;

const OPENAPI_SPEC = {
  openapi: "3.0.0",
  info: {
    title: "Breakpoint Sentinel API",
    version: "1.0.0",
    description: "API Schema Drift & Webhook Reliability Sentinel"
  },
  paths: {
    "/api/diff": {
      post: {
        summary: "Diff two JSON schemas or payloads for breaking changes",
        requestBody: {
          required: true,
          content: { "application/json": { schema: { type: "object", properties: { baseline: { type: "object" }, current: { type: "object" } } } } }
        },
        responses: { 200: { description: "Diff result" } }
      }
    },
    "/api/verify-webhook": {
      post: {
        summary: "Verify webhook HMAC signature",
        requestBody: {
          required: true,
          content: { "application/json": { schema: { type: "object", properties: { rawPayload: { type: "string" }, secret: { type: "string" }, headerSignature: { type: "string" } } } } }
        },
        responses: { 200: { description: "Verification result" } }
      }
    },
    "/api/deadman/ping": {
      post: {
        summary: "Register or refresh deadman heartbeat",
        responses: { 200: { description: "Ping recorded" } }
      }
    },
    "/api/deadman/status": {
      get: {
        summary: "Check deadman switch health",
        responses: { 200: { description: "Health status" } }
      }
    }
  }
};

const HTML_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Breakpoint — API Drift & Webhook Sentinel</title>
  <style>
    :root {
      --bg: #090d16;
      --card: #131b2e;
      --border: #233252;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --danger: #f87171;
      --success: #4ade80;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: var(--bg); color: var(--text); padding: 2rem; line-height: 1.5; }
    .container { max-width: 1000px; margin: 0 auto; }
    header { margin-bottom: 2rem; border-bottom: 1px solid var(--border); padding-bottom: 1.5rem; }
    h1 { font-size: 2rem; font-weight: 700; color: #fff; display: flex; align-items: center; gap: 0.5rem; }
    .tagline { color: var(--muted); margin-top: 0.5rem; font-size: 1.1rem; }
    .badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 9999px; font-size: 0.8rem; font-weight: 600; background: rgba(56, 189, 248, 0.15); color: var(--accent); border: 1px solid rgba(56, 189, 248, 0.3); }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-top: 1.5rem; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.5rem; }
    h2 { font-size: 1.25rem; margin-bottom: 1rem; color: #fff; }
    textarea { width: 100%; height: 160px; background: #0c1220; border: 1px solid var(--border); border-radius: 6px; color: #e2e8f0; font-family: monospace; font-size: 0.85rem; padding: 0.75rem; margin-bottom: 1rem; resize: vertical; }
    button { background: var(--accent); color: #090d16; font-weight: 600; border: none; padding: 0.6rem 1.2rem; border-radius: 6px; cursor: pointer; transition: opacity 0.2s; }
    button:hover { opacity: 0.9; }
    pre { background: #0c1220; border: 1px solid var(--border); border-radius: 6px; padding: 1rem; font-family: monospace; font-size: 0.85rem; color: #38bdf8; overflow-x: auto; max-height: 250px; }
    .links { margin-top: 2rem; display: flex; gap: 1rem; }
    .links a { color: var(--accent); text-decoration: none; font-size: 0.9rem; }
    .links a:hover { text-decoration: underline; }
    .risk-pill { font-weight: bold; padding: 0.2rem 0.5rem; border-radius: 4px; }
    .risk-high { background: rgba(248, 113, 113, 0.2); color: var(--danger); border: 1px solid var(--danger); }
    .risk-low { background: rgba(74, 222, 128, 0.2); color: var(--success); border: 1px solid var(--success); }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <h1><span>⚡</span> Breakpoint Sentinel</h1>
        <span class="badge">v1.0.0 Production</span>
      </div>
      <p class="tagline">Demand-Validated Schema Drift & Webhook Sentinel. Catch breaking API changes and silent webhook drops before customers notice.</p>
      <div class="links">
        <a href="/openapi.json">OpenAPI Spec (JSON)</a>
        <a href="/SKILL.md">SKILL.md (Autonomous Agents)</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="/health">Health Endpoint</a>
      </div>
    </header>

    <div class="grid">
      <div class="card">
        <h2>Live Schema Drift Tester</h2>
        <p style="color: var(--muted); font-size: 0.85rem; margin-bottom: 0.5rem;">Baseline API Contract (JSON)</p>
        <textarea id="baseJson">{\n  "id": "usr_9912",\n  "status": "active",\n  "account": {\n    "tier": "pro",\n    "billing_email": "ceo@acme.inc"\n  }\n}</textarea>
        
        <p style="color: var(--muted); font-size: 0.85rem; margin-bottom: 0.5rem;">Current / Incoming Sample (JSON)</p>
        <textarea id="currJson">{\n  "id": "usr_9912",\n  "status": "active",\n  "account": {\n    "tier": "pro"\n  },\n  "new_feature_flag": true\n}</textarea>

        <button onclick="runDiff()">Run Structural Drift Check</button>
      </div>

      <div class="card">
        <h2>Sentinel Analysis Report</h2>
        <div id="statusBadge" style="margin-bottom: 1rem;">Click 'Run Structural Drift Check' to analyze</div>
        <pre id="outputResult">// Diff analysis output will appear here...</pre>
      </div>
    </div>
  </div>

  <script>
    async function runDiff() {
      const out = document.getElementById('outputResult');
      const badge = document.getElementById('statusBadge');
      out.textContent = 'Analyzing contracts...';

      try {
        const baseline = JSON.parse(document.getElementById('baseJson').value);
        const current = JSON.parse(document.getElementById('currJson').value);

        const res = await fetch('/api/diff', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ baseline, current })
        });
        const data = await res.json();

        if (data.ok) {
          const resObj = data.result;
          out.textContent = JSON.stringify(resObj, null, 2);
          if (!resObj.isCompatible) {
            badge.innerHTML = '<span class="risk-pill risk-high">BREAKING CHANGE DETECTED (Risk Score: ' + resObj.riskScore + '/100)</span>';
          } else {
            badge.innerHTML = '<span class="risk-pill risk-low">BACKWARDS COMPATIBLE (Risk Score: ' + resObj.riskScore + '/100)</span>';
          }
        } else {
          out.textContent = JSON.stringify(data, null, 2);
          badge.innerHTML = '<span style="color:var(--danger)">Error: ' + data.error + '</span>';
        }
      } catch (e) {
        out.textContent = 'JSON Parse Error: ' + e.message;
        badge.innerHTML = '<span style="color:var(--danger)">Parse Failure</span>';
      }
    }
  </script>
</body>
</html>
`;
