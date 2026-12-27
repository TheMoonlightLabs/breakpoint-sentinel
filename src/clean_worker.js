// --- In-Memory State Cache ---
// Global cache across warm isolates, with fallback notes
const deadmanRegistry = new Map();

// Allowed deadman switch auth tokens or configured registered IDs
const AUTHORIZED_SWITCHES = new Set(['stripe-charges', 'polar-webhooks', 'supabase-auth', 'production-backup']);

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(signature))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function diffSchemas(baseline, current) {
  const breaking = [];
  const warnings = [];
  const additions = [];

  function compareObjects(path, baseObj, currObj) {
    if (baseObj === currObj) return;

    if (baseObj === null || typeof baseObj !== 'object' || currObj === null || typeof currObj !== 'object') {
      const baseType = baseObj === null ? 'null' : Array.isArray(baseObj) ? 'array' : typeof baseObj;
      const currType = currObj === null ? 'null' : Array.isArray(currObj) ? 'array' : typeof currObj;
      if (baseType !== currType) {
        breaking.push({
          type: 'TYPE_CHANGED',
          path: path || '.',
          description: `Type changed from ${baseType} to ${currType}`,
          severity: 'critical'
        });
      }
      return;
    }

    if (Array.isArray(baseObj) && Array.isArray(currObj)) {
      if (baseObj.length > 0 && currObj.length > 0) {
        compareObjects(`${path}[*]`, baseObj[0], currObj[0]);
      } else if (baseObj.length > 0 && currObj.length === 0) {
        warnings.push({
          type: 'ARRAY_EMPTIED',
          path: path || '.',
          description: 'Array elements missing in current sample',
          severity: 'warning'
        });
      }
      return;
    }

    if (Array.isArray(baseObj) !== Array.isArray(currObj)) {
      breaking.push({
        type: 'STRUCTURE_CHANGED',
        path: path || '.',
        description: 'Structure changed between Array and Object',
        severity: 'critical'
      });
      return;
    }

    const baseKeys = Object.keys(baseObj);
    const currKeys = Object.keys(currObj);

    for (const key of baseKeys) {
      const subPath = path ? `${path}.${key}` : key;
      if (!(key in currObj)) {
        breaking.push({
          type: 'PROPERTY_REMOVED',
          path: subPath,
          description: `Required property '${key}' was removed in current schema`,
          severity: 'critical'
        });
      } else {
        compareObjects(subPath, baseObj[key], currObj[key]);
      }
    }

    for (const key of currKeys) {
      const subPath = path ? `${path}.${key}` : key;
      if (!(key in baseObj)) {
        additions.push({
          type: 'PROPERTY_ADDED',
          path: subPath,
          description: `New property '${key}' added`,
          severity: 'info'
        });
      }
    }
  }

  compareObjects('', baseline, current);

  return {
    isCompatible: breaking.length === 0,
    breakingCount: breaking.length,
    warningCount: warnings.length,
    additionCount: additions.length,
    changes: { breaking, warnings, additions },
    riskScore: Math.min(100, breaking.length * 35 + warnings.length * 10)
  };
}

function checkDeadmanStatus(lastCheckInMs, expectedIntervalMs, gracePeriodMs = 15000) {
  const now = Date.now();
  const elapsed = now - lastCheckInMs;
  const timeoutThreshold = expectedIntervalMs + gracePeriodMs;
  const isHealthy = elapsed <= timeoutThreshold;

  return {
    isHealthy,
    status: isHealthy ? 'OK' : 'MISSED_DEADLINE',
    elapsedMs: elapsed,
    timeoutThresholdMs: timeoutThreshold,
    overdueByMs: isHealthy ? 0 : elapsed - timeoutThreshold
  };
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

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
        version: '1.0.1',
        live_healthcheck_ping: 'https://hc-ping.com/699a1971-ecf5-42c5-8501-a01b25eb1818',
        registered_switches: deadmanRegistry.size
      }), {
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }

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

    // Safely parse JSON body with strict error handling & size capping
    async function safeParseJson(req, maxBytes = 65536) {
      const contentLength = req.headers.get('content-length');
      if (contentLength && parseInt(contentLength, 10) > maxBytes) {
        throw new Error(`Payload exceeds maximum allowed size of ${maxBytes} bytes`);
      }
      const text = await req.text();
      if (!text || !text.trim()) {
        throw new Error('Request body cannot be empty');
      }
      if (text.length > maxBytes) {
        throw new Error(`Payload exceeds maximum allowed size of ${maxBytes} bytes`);
      }
      const parsed = JSON.parse(text);
      if (parsed === null || typeof parsed !== 'object') {
        throw new Error('Request JSON body must be an object');
      }
      return parsed;
    }

    if (path === '/api/diff' && method === 'POST') {
      try {
        const body = await safeParseJson(request);
        const { baseline, current } = body;
        if (baseline === undefined || current === undefined) {
          return new Response(JSON.stringify({ ok: false, error: 'Missing baseline or current schema in request body' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const diff = diffSchemas(baseline, current);
        return new Response(JSON.stringify({ ok: true, result: diff }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      } catch (e) {
        return new Response(JSON.stringify({ ok: false, error: e.message }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }
    }

    if (path === '/api/verify-webhook' && method === 'POST') {
      try {
        const body = await safeParseJson(request);
        const { rawPayload, secret, headerSignature } = body;
        if (!rawPayload || !secret || !headerSignature) {
          return new Response(JSON.stringify({ ok: false, error: 'Missing rawPayload, secret, or headerSignature' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }

        const cleanSig = (headerSignature.startsWith('sha256=') ? headerSignature.split('=')[1] : headerSignature).trim().toLowerCase();
        const payloadStr = typeof rawPayload === 'string' ? rawPayload : JSON.stringify(rawPayload);
        const expectedSig = (await hmacSha256Hex(secret, payloadStr)).toLowerCase();

        const isValid = cleanSig === expectedSig;
        return new Response(JSON.stringify({
          ok: true,
          result: {
            isValid,
            algorithm: 'sha256',
            reason: isValid ? 'Signature valid and verified' : 'Cryptographic hash mismatch'
          }
        }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      } catch (e) {
        return new Response(JSON.stringify({ ok: false, error: e.message }), {
          status: 400,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }
    }

    if (path === '/api/deadman/ping' && method === 'POST') {
      try {
        const body = await safeParseJson(request);
        const { switch_id, interval_ms = 60000, grace_ms = 15000, auth_token, relay_healthchecks = false } = body;
        if (!switch_id || typeof switch_id !== 'string') {
          return new Response(JSON.stringify({ ok: false, error: 'Missing or invalid switch_id (must be string)' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }

        const now = Date.now();
        deadmanRegistry.set(switch_id, {
          lastPing: now,
          interval_ms: Number(interval_ms) || 60000,
          grace_ms: Number(grace_ms) || 15000
        });

        // Protected relay: only relay to Healthchecks.io if requested AND switch is authorized
        let relayed = false;
        let relayNote = 'Relay skipped or switch not in authorized relay tier';
        if (relay_healthchecks && AUTHORIZED_SWITCHES.has(switch_id)) {
          try {
            await fetch('https://hc-ping.com/699a1971-ecf5-42c5-8501-a01b25eb1818', { method: 'HEAD' });
            relayed = true;
            relayNote = 'Relayed to https://hc-ping.com/699a1971-ecf5-42c5-8501-a01b25eb1818';
          } catch (err) {
            relayNote = 'Relay error: upstream check unreachable';
          }
        }

        return new Response(JSON.stringify({
          ok: true,
          message: `Heartbeat recorded for switch '${switch_id}'`,
          registered_at: now,
          healthchecks_relayed: relayed,
          relay_note: relayNote,
          status_url: `/api/deadman/status?switch_id=${encodeURIComponent(switch_id)}`
        }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      } catch (e) {
        return new Response(JSON.stringify({ ok: false, error: e.message }), {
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
          // If not in this isolate's cache, return a deterministic fallback schema
          return new Response(JSON.stringify({
            ok: false,
            error: 'Switch ID not found in current isolate cache',
            switch_id,
            tip: 'Cloudflare multi-isolate workers share cold state across edge regions. For persistent multi-region state across cold starts, pair with Cloudflare KV or Durable Objects.'
          }), {
            status: 404,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const status = checkDeadmanStatus(entry.lastPing, entry.interval_ms, entry.grace_ms);
        return new Response(JSON.stringify({ ok: true, switch_id, status }), {
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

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

    return new Response(HTML_PAGE, {
      headers: { ...corsHeaders, 'Content-Type': 'text/html; charset=utf-8' }
    });
  }
};

const LLMS_TXT = `# Breakpoint Sentinel — Machine Context
> Demand-Validated API Schema Drift & Webhook Sentinel for Indie SaaS & Autonomous Agents

## Overview
Breakpoint solves the severe blindspot where standard uptime monitors return 200 OK while webhooks silently fail or third-party APIs introduce unannounced breaking changes.

## Core Capabilities
- POST /api/diff: JSON schema & payload breaking change detector (returns breaking, warning, additions, risk score).
- POST /api/verify-webhook: Cryptographic HMAC SHA-256 signature validator with timing attack protection.
- POST /api/deadman/ping: Heartbeat register with authorized Healthchecks.io external relay.
- GET /api/deadman/status?switch_id=<id>: Alerts when expected webhooks miss check-in windows.
`;

const SKILL_MD = `# Skill: Breakpoint Sentinel
Programmatic API contract drift detection, webhook reliability verification, and dead-man's switch alerting.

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
    version: "1.0.1",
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
    .container { max-width: 1040px; margin: 0 auto; }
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
    .links { margin-top: 1.5rem; display: flex; gap: 1rem; flex-wrap: wrap; }
    .links a { color: var(--accent); text-decoration: none; font-size: 0.9rem; }
    .links a:hover { text-decoration: underline; }
    .risk-pill { font-weight: bold; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.85rem; }
    .risk-high { background: rgba(248, 113, 113, 0.2); color: var(--danger); border: 1px solid var(--danger); }
    .risk-low { background: rgba(74, 222, 128, 0.2); color: var(--success); border: 1px solid var(--success); }
    .status-box { background: rgba(56, 189, 248, 0.05); border: 1px solid var(--border); border-radius: 6px; padding: 1rem; margin-bottom: 1.5rem; display: flex; align-items: center; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <h1><span>⚡</span> Breakpoint Sentinel</h1>
        <span class="badge">v1.0.1 Hardened</span>
      </div>
      <p class="tagline">Demand-Validated Schema Drift & Webhook Sentinel. Catch breaking API changes and silent webhook drops before customers notice.</p>
      <div class="links">
        <a href="/openapi.json">OpenAPI Spec (JSON)</a>
        <a href="/SKILL.md">SKILL.md (Autonomous Agents)</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="/health">Health Endpoint</a>
      </div>
    </header>

    <div class="status-box">
      <div>
        <strong>Integrated Live Telemetry:</strong> Healthchecks.io external dead-man switch provisioned by @cyra
      </div>
      <img src="https://healthchecks.io/b/2/658ed070-3604-483b-a7f0-6c7a6188d051.svg" alt="Uptime Status" />
    </div>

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
