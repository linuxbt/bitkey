import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import type { Env } from '../src/types';
import { getConfiguredWebAuthnAllowedOrigins } from '../src/utils/origins';
import { applyCors, handleCors } from '../src/utils/response';

const env = {} as Env;

test('only the iframe connector drops anti-framing headers', () => {
  const connectorRequest = new Request('https://vault.example.test/webauthn-connector.html');
  const connector = applyCors(connectorRequest, new Response('<!doctype html>'), env);
  assert.equal(connector.headers.get('X-Frame-Options'), null);
  // WebAuthn connector gets its own stricter CSP: no embedding allowed, scripts from self.
  assert.match(connector.headers.get('Content-Security-Policy') || '', /default-src 'none'/);
  assert.match(connector.headers.get('Content-Security-Policy') || '', /script-src 'self'/);
  // The connector page must remain frameable by official clients, so it
  // intentionally omits frame-ancestors and X-Frame-Options.
  assert.doesNotMatch(connector.headers.get('Content-Security-Policy') || '', /frame-ancestors/);

  for (const path of ['/', '/webauthn-fallback-connector.html', '/webauthn-mobile-connector.html']) {
    const request = new Request(`https://vault.example.test${path}`);
    // The asset server always serves HTML pages with text/html, including "/".
    const response = applyCors(
      request,
      new Response('<!doctype html>', { headers: { 'Content-Type': 'text/html; charset=utf-8' } }),
      env
    );
    assert.equal(response.headers.get('X-Frame-Options'), 'DENY');
    // Main SPA and fallback pages get the full HTML CSP.
    assert.match(response.headers.get('Content-Security-Policy') || '', /default-src 'self'/);
    assert.match(response.headers.get('Content-Security-Policy') || '', /script-src 'self'/);
    assert.match(response.headers.get('Content-Security-Policy') || '', /style-src 'self' 'unsafe-inline'/);
  // Same-origin WebSocket only: bare ws:/wss: would allow every host.
  assert.ok((response.headers.get('Content-Security-Policy') || '')
    .includes("connect-src 'self' https://api.pwnedpasswords.com"));
  assert.doesNotMatch(response.headers.get('Content-Security-Policy') || '', /ws: wss:/);
    assert.match(response.headers.get('Content-Security-Policy') || '', /object-src 'none'/);
    assert.match(response.headers.get('Content-Security-Policy') || '', /base-uri 'none'/);
    assert.match(response.headers.get('Content-Security-Policy') || '', /form-action 'none'/);
    assert.match(response.headers.get('Content-Security-Policy') || '', /frame-ancestors 'none'/);
    assert.match(response.headers.get('Content-Security-Policy') || '', /upgrade-insecure-requests/);
  }
});

test('connector pages load external scripts only, so script-src self does not kill them', async () => {
  for (const name of ['webauthn-connector', 'webauthn-fallback-connector', 'webauthn-mobile-connector']) {
    const html = await readFile(new URL(`../webapp/public/${name}.html`, import.meta.url), 'utf8');
    // No inline <script> block: the CSP above is script-src 'self' with no
    // 'unsafe-inline', so an inline block would never execute.
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/, name);
    assert.match(html, new RegExp(`<script type="module" src="/${name}\\.js"></script>`), name);
    const script = await readFile(new URL(`../webapp/public/${name}.js`, import.meta.url), 'utf8');
    assert.ok(script.trim().length > 0, name);
  }
});

test('official Bitwarden desktop origin receives credentialed CORS', () => {
  assert.ok(getConfiguredWebAuthnAllowedOrigins(env).includes('bw-desktop-file://bundle'));
  const preflight = handleCors(new Request('https://vault.example.test/api/sync', {
    method: 'OPTIONS',
    headers: {
      Origin: 'bw-desktop-file://bundle',
      'Access-Control-Request-Headers': 'authorization, content-type',
    },
  }), env);
  assert.equal(preflight.headers.get('Access-Control-Allow-Origin'), 'bw-desktop-file://bundle');
  assert.equal(preflight.headers.get('Access-Control-Allow-Credentials'), 'true');
});

test('Worker assets preserve exact official connector .html paths', async () => {
  for (const configUrl of [
    new URL('../wrangler.toml', import.meta.url),
    new URL('../wrangler.kv.toml', import.meta.url),
  ]) {
    const config = await readFile(configUrl, 'utf8');
    const assetsSection = config.match(/\[assets\]([\s\S]*?)(?=\n\[|$)/)?.[1] || '';
    assert.match(assetsSection, /^\s*html_handling\s*=\s*"none"\s*$/m);
  }
});
