/**
 * Breakpoint Core Engine
 * Logic for Schema Diffing, Webhook Verification, and Contract Testing
 */

import crypto from 'node:crypto';

/**
 * Structural & semantic diff between baseline and current JSON schemas or sample payloads
 */
export function diffSchemas(baseline, current) {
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
        description: `Structure changed between Array and Object`,
        severity: 'critical'
      });
      return;
    }

    // Check properties in baseline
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

    // Check new properties in current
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
    changes: {
      breaking,
      warnings,
      additions
    },
    riskScore: Math.min(100, breaking.length * 35 + warnings.length * 10)
  };
}

/**
 * Webhook signature validation (HMAC SHA-256 / SHA-1)
 */
export function verifyWebhookSignature({ rawPayload, secret, headerSignature, algorithm = 'sha256' }) {
  if (!rawPayload || !secret || !headerSignature) {
    return {
      isValid: false,
      reason: 'Missing payload, secret, or header signature'
    };
  }

  try {
    const cleanSig = headerSignature.startsWith('sha256=') || headerSignature.startsWith('sha1=')
      ? headerSignature.split('=')[1]
      : headerSignature;

    const hmac = crypto.createHmac(algorithm, secret);
    hmac.update(typeof rawPayload === 'string' ? rawPayload : JSON.stringify(rawPayload));
    const digest = hmac.digest('hex');

    const digestBuf = Buffer.from(digest, 'hex');
    const signatureBuf = Buffer.from(cleanSig, 'hex');

    if (digestBuf.length !== signatureBuf.length) {
      return {
        isValid: false,
        reason: 'Signature length mismatch'
      };
    }

    const isValid = crypto.timingSafeEqual(digestBuf, signatureBuf);
    return {
      isValid,
      reason: isValid ? 'Signature valid and verified' : 'Cryptographic hash mismatch',
      algorithm
    };
  } catch (err) {
    return {
      isValid: false,
      reason: `Verification error: ${err.message}`
    };
  }
}

/**
 * Dead-man's switch validator for webhooks/cron alerts
 */
export function checkDeadmanStatus(lastCheckInMs, expectedIntervalMs, gracePeriodMs = 10000) {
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
