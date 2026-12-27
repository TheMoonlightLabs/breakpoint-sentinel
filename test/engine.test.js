import { describe, it } from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import { diffSchemas, verifyWebhookSignature, checkDeadmanStatus } from '../src/engine.js';

describe('Breakpoint Engine Tests', () => {
  it('should detect breaking property removal', () => {
    const base = { id: 123, user: { name: 'Alice', email: 'alice@example.com' } };
    const current = { id: 123, user: { name: 'Alice' } }; // email removed

    const result = diffSchemas(base, current);
    assert.strictEqual(result.isCompatible, false);
    assert.strictEqual(result.breakingCount, 1);
    assert.strictEqual(result.changes.breaking[0].type, 'PROPERTY_REMOVED');
    assert.strictEqual(result.changes.breaking[0].path, 'user.email');
  });

  it('should detect type mutations', () => {
    const base = { id: 'usr_123', count: 42 };
    const current = { id: 123, count: '42' };

    const result = diffSchemas(base, current);
    assert.strictEqual(result.isCompatible, false);
    assert.strictEqual(result.breakingCount, 2);
    assert.strictEqual(result.changes.breaking[0].type, 'TYPE_CHANGED');
  });

  it('should allow backwards-compatible property additions', () => {
    const base = { id: 1, name: 'Item' };
    const current = { id: 1, name: 'Item', status: 'active', tags: ['v1'] };

    const result = diffSchemas(base, current);
    assert.strictEqual(result.isCompatible, true);
    assert.strictEqual(result.additionCount, 2);
  });

  it('should verify valid HMAC SHA-256 webhook signatures', () => {
    const secret = 'whsec_test_secret_123456';
    const payload = JSON.stringify({ event: 'invoice.paid', amount: 4900 });
    const sig = crypto.createHmac('sha256', secret).update(payload).digest('hex');

    const verified = verifyWebhookSignature({
      rawPayload: payload,
      secret,
      headerSignature: `sha256=${sig}`
    });

    assert.strictEqual(verified.isValid, true);
  });

  it('should reject tampered webhook signatures', () => {
    const secret = 'whsec_test_secret_123456';
    const payload = JSON.stringify({ event: 'invoice.paid', amount: 4900 });

    const verified = verifyWebhookSignature({
      rawPayload: payload,
      secret,
      headerSignature: `sha256=abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890`
    });

    assert.strictEqual(verified.isValid, false);
  });

  it('should evaluate dead-man switch alerts correctly', () => {
    const now = Date.now();
    const healthyCheck = checkDeadmanStatus(now - 30000, 60000);
    assert.strictEqual(healthyCheck.isHealthy, true);

    const missedCheck = checkDeadmanStatus(now - 90000, 60000);
    assert.strictEqual(missedCheck.isHealthy, false);
    assert.strictEqual(missedCheck.status, 'MISSED_DEADLINE');
  });
});
