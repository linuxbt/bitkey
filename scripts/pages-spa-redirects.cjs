const fs = require('node:fs');
const path = require('node:path');

const distDir = path.resolve(__dirname, '..', 'dist');

// deep127440 C9: never write through a symlink. A symlinked dist/
// (or a symlinked _redirects/_headers inside it) would make these
// writes land outside the tree, overwriting whatever the link
// points at. Reject symlinks up front and open with O_NOFOLLOW
// where the platform supports it, so the check cannot be raced.
function assertNotSymlink(target) {
  try {
    if (fs.lstatSync(target).isSymbolicLink()) {
      throw new Error(`Refusing to write through symlinked path ${target}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
}
function writeNoFollow(target, content) {
  assertNotSymlink(target);
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const fd = fs.openSync(
    target,
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollow,
    0o644
  );
  try {
    fs.writeFileSync(fd, content);
  } finally {
    fs.closeSync(fd);
  }
}

assertNotSymlink(distDir);
fs.mkdirSync(distDir, { recursive: true });
writeNoFollow(path.join(distDir, '_redirects'), '/* /index.html 200\n');

// Cloudflare Pages serves the demo without the Worker's response
// header layer (src/utils/response.ts), so mirror its security
// headers here. The framed WebAuthn connector keeps its own
// stricter policy and framing allowance, exactly as on the Worker.
const permissionsPolicy = 'camera=(self), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), midi=(), display-capture=(), autoplay=(), accelerometer=(), gyroscope=(), magnetometer=(), idle-detection=(), screen-wake-lock=(), xr-spatial-tracking=(), picture-in-picture=(), web-share=(), clipboard-read=(self), publickey-credentials-get=(self), publickey-credentials-create=(self)';
const contentSecurityPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://api.pwnedpasswords.com; worker-src 'self'; font-src 'self'; manifest-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; upgrade-insecure-requests";

writeNoFollow(path.join(distDir, '_headers'), [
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
