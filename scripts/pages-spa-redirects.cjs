const fs = require('node:fs');
const path = require('node:path');

const distDir = path.resolve(__dirname, '..', 'dist');

fs.mkdirSync(distDir, { recursive: true });
fs.writeFileSync(path.join(distDir, '_redirects'), '/* /index.html 200\n');

// Cloudflare Pages serves the demo without the Worker's response
// header layer (src/utils/response.ts), so mirror its security
// headers here. The framed WebAuthn connector keeps its own
// stricter policy and framing allowance, exactly as on the Worker.
const permissionsPolicy = 'camera=(self), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), midi=(), display-capture=(), autoplay=(), accelerometer=(), gyroscope=(), magnetometer=(), idle-detection=(), screen-wake-lock=(), xr-spatial-tracking=(), picture-in-picture=(), web-share=(), clipboard-read=(self), publickey-credentials-get=(self), publickey-credentials-create=(self)';
const contentSecurityPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://api.pwnedpasswords.com; worker-src 'self'; font-src 'self'; manifest-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; upgrade-insecure-requests";

fs.writeFileSync(path.join(distDir, '_headers'), [
  '/*',
  '  X-Content-Type-Options: nosniff',
  '  Referrer-Policy: no-referrer',
  `  Permissions-Policy: ${permissionsPolicy}`,
  '  Strict-Transport-Security: max-age=31536000',
  '  X-Frame-Options: DENY',
  `  Content-Security-Policy: ${contentSecurityPolicy}`,
  '',
  '/index.html',
  '  Cache-Control: no-cache',
  '',
  '/sw.js',
  '  Cache-Control: no-cache',
  '',
  // deep37440 F9: all three connector pages get the same exemption;
  // exempting only the framed connector left fallback/mobile under
  // frame-ancestors 'none' + publickey (self) on Pages.
  ...['/webauthn-connector.html', '/webauthn-fallback-connector.html', '/webauthn-mobile-connector.html']
    .flatMap((connectorPath) => [
      connectorPath,
      '  ! X-Frame-Options',
      "  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
      '  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), midi=(), display-capture=(), autoplay=(), accelerometer=(), gyroscope=(), magnetometer=(), idle-detection=(), screen-wake-lock=(), xr-spatial-tracking=(), picture-in-picture=(), web-share=(), clipboard-read=(), publickey-credentials-get=*, publickey-credentials-create=*',
      '',
    ]),
].join('\n'));
