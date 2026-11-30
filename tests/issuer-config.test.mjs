import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveIssuer } from '../apps/id/dist/config.js';

test('production issuer configuration fails closed without an explicit issuer', () => {
  assert.throws(
    () => resolveIssuer(undefined, 'production'),
    /MW_RID_ISSUER is required in production/,
  );
});

test('production issuer configuration accepts an explicit issuer', () => {
  assert.equal(
    resolveIssuer(undefined, 'production', 'https://id.moonwitness.example'),
    'https://id.moonwitness.example',
  );
});

test('development issuer configuration keeps the local fallback', () => {
  assert.equal(
    resolveIssuer(undefined, 'development', undefined, 'http://127.0.0.1:4480'),
    'http://127.0.0.1:4480',
  );
});
