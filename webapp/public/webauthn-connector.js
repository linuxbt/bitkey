const OFFICIAL_DESKTOP_ORIGIN = 'bw-desktop-file://bundle';

// deep49440 H1: the official browser-extension origins are public
// store IDs, hard-coded here (keep in sync with
// OFFICIAL_BITWARDEN_BROWSER_EXTENSION_ORIGINS in
// src/utils/origins.ts) instead of fetched from /api/web-bootstrap:
// bootstrap must not echo the operator-configured https origins to
// unauthenticated callers, and the extension parent only ever needs
// these three.
export const OFFICIAL_EXTENSION_ORIGINS = [
  'chrome-extension://nngceckbapebfimnlniiiahkandclblb',
  'chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh',
  'chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn',
];

function safeDecodeURIComponent(value) {
  let decoded = String(value || '');
  for (let index = 0; index < 2 && /%[0-9a-f]{2}/i.test(decoded); index += 1) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch (_error) {
      break;
    }
  }
  return decoded;
}

export function decodeBase64Utf8(value) {
  let normalized = String(value || '').replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/');
  normalized += '='.repeat((4 - (normalized.length % 4 || 4)) % 4);
  let binary;
  try {
    binary = atob(normalized);
  } catch (_error) {
    throw new Error('Cannot parse WebAuthn data.');
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
  return decodeURIComponent(Array.from(bytes, (byte) => `%${byte.toString(16).padStart(2, '0')}`).join(''));
}

export function bytesFromBase64Url(value) {
  // deep3240: input size caps (challenge / credential ids).
  if (String(value || '').length > 4096) throw new Error('Cannot parse WebAuthn data.');
  let normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  normalized += '='.repeat((4 - (normalized.length % 4 || 4)) % 4);
  try {
    return Uint8Array.from(atob(normalized), (character) => character.charCodeAt(0));
  } catch (_error) {
    throw new Error('Cannot parse WebAuthn data.');
  }
}

// Manual tail scan instead of a trailing-repeat regex
// (CodeQL js/polynomial-redos): linear on any '=' run.
function stripTrailingEquals(value) {
  let end = value.length;
  while (end > 0 && value[end - 1] === '=') end -= 1;
  return value.slice(0, end);
}

export function base64UrlFromBuffer(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = '';
  for (let index = 0; index < bytes.length; index += 1) binary += String.fromCharCode(bytes[index]);
  return stripTrailingEquals(btoa(binary).replace(/\+/g, '-').replace(/\//g, '_'));
}

export function parseConnectorRequest(search) {
  const params = search instanceof URLSearchParams
    ? search
    : new URLSearchParams(String(search || '').replace(/^\?/, ''));
  const parentUrl = safeDecodeURIComponent(params.get('parent'));
  const encodedData = params.get('data');
  if (!parentUrl) throw new Error('No parent.');
  if (!encodedData) throw new Error('No data.');
  if (encodedData.length > 65536) throw new Error('Cannot parse data.');

  let parsedParent;
  try {
    parsedParent = new URL(parentUrl);
  } catch (_error) {
    throw new Error('Invalid parent.');
  }

  let webauthnJson;
  if (params.get('v') === '1') {
    webauthnJson = decodeBase64Utf8(encodedData);
  } else {
    let payload;
    try {
      payload = JSON.parse(decodeBase64Utf8(encodedData));
    } catch (_error) {
      throw new Error('Cannot parse data.');
    }
    if (!payload || (typeof payload.data !== 'string' && typeof payload.data !== 'object')) {
      throw new Error('Cannot parse data.');
    }
    webauthnJson = typeof payload.data === 'string' ? payload.data : JSON.stringify(payload.data);
  }

  return {
    parentUrl,
    parentProtocol: parsedParent.protocol.toLowerCase(),
    parentOrigin: parsedParent.origin,
    webauthnJson,
    buttonText: safeDecodeURIComponent(params.get('btnText')),
    awaitingText: safeDecodeURIComponent(params.get('btnAwaitingInteractionText')),
  };
}

export function normalizePublicKeyOptions(webauthnJson, connectorHostname) {
  const source = typeof webauthnJson === 'string' ? JSON.parse(webauthnJson) : webauthnJson;
  if (!source || typeof source !== 'object' || !source.challenge) throw new Error('Cannot parse WebAuthn data.');
  // deep31440/deep115440 batch11: extensions are allowlisted to
  // appid only, in and out (see buildCredentialData) — this
  // connector is the 2FA assertion surface, and a parent-supplied
  // PRF evaluation would turn a security-key touch into key
  // material for whoever framed the page; largeBlob/credBlob and
  // friends likewise never ride through. User
  // verification is forced, and a supplied rpId must be a
  // registrable suffix of the connector hostname — the options arrive
  // from the parent page, so they are not trusted as-is. The server
  // already issues userVerification 'required', so the official
  // desktop/extension flows are unchanged.
  const publicKey = { ...source, challenge: bytesFromBase64Url(source.challenge), userVerification: 'required' };
  if (publicKey.extensions && typeof publicKey.extensions === 'object') {
    publicKey.extensions = 'appid' in publicKey.extensions
      ? { appid: publicKey.extensions.appid }
      : {};
  }
  if (publicKey.rpId === null || publicKey.rpId === undefined || publicKey.rpId === '') {
    delete publicKey.rpId;
  } else {
    if (typeof publicKey.rpId !== 'string') throw new Error('Invalid rpId.');
    const hostname = String(connectorHostname ?? globalThis.location?.hostname ?? '')
      .trim().toLowerCase().replace(/\.$/, '');
    const rpId = publicKey.rpId.trim().toLowerCase().replace(/\.$/, '');
    if (hostname && rpId !== hostname && (!rpId.includes('.') || !hostname.endsWith(`.${rpId}`))) {
      throw new Error('Invalid rpId.');
    }
    publicKey.rpId = rpId;
  }
  if (Array.isArray(source.allowCredentials)) {
    if (source.allowCredentials.length > 64) throw new Error('Cannot parse WebAuthn data.');
    publicKey.allowCredentials = source.allowCredentials.map((credential) => ({
      ...credential,
      id: bytesFromBase64Url(credential?.id),
    }));
  }
  return publicKey;
}

export function buildCredentialData(assertedCredential) {
  const response = assertedCredential?.response;
  if (!assertedCredential || !response?.authenticatorData || !response?.clientDataJSON || !response?.signature) {
    throw new Error('The authenticator returned an incomplete response.');
  }
  const extensionResults = typeof assertedCredential.getClientExtensionResults === 'function'
    ? assertedCredential.getClientExtensionResults()
    : {};
  // deep31440/deep115440 batch11: never hand PRF output (or any
  // non-appid extension result) back to the parent (see
  // normalizePublicKeyOptions); only the appid boolean passes.
  const extensions = extensionResults && typeof extensionResults === 'object'
    && 'appid' in extensionResults
    ? { appid: extensionResults.appid }
    : {};
  return JSON.stringify({
    id: assertedCredential.id,
    rawId: base64UrlFromBuffer(assertedCredential.rawId),
    type: assertedCredential.type,
    extensions,
    response: {
      authenticatorData: base64UrlFromBuffer(response.authenticatorData),
      clientDataJson: base64UrlFromBuffer(response.clientDataJSON),
      signature: base64UrlFromBuffer(response.signature),
    },
  });
}

function normalizeAllowedOrigin(value) {
  try {
    const url = new URL(String(value || ''));
    return url.protocol && url.host ? `${url.protocol}//${url.host}` : '';
  } catch (_error) {
    return '';
  }
}

function isExtensionOrigin(origin) {
  return origin.startsWith('chrome-extension://')
    || origin.startsWith('moz-extension://')
    || origin.startsWith('safari-web-extension://');
}

export function resolveParentChannel(request, connectorOrigin, allowedOrigins = []) {
  if (request.parentProtocol === 'file:') {
    return { eventOrigin: 'null', targetOrigin: request.parentUrl };
  }

  const parentOrigin = normalizeAllowedOrigin(request.parentUrl);
  if (!parentOrigin) throw new Error('Invalid parent.');
  if (parentOrigin === connectorOrigin) {
    return { eventOrigin: parentOrigin, targetOrigin: parentOrigin };
  }
  if (parentOrigin === OFFICIAL_DESKTOP_ORIGIN) {
    return { eventOrigin: parentOrigin, targetOrigin: request.parentUrl };
  }
  const trustedOrigins = allowedOrigins.map(normalizeAllowedOrigin).filter(Boolean);
  if (isExtensionOrigin(parentOrigin) && trustedOrigins.includes(parentOrigin)) {
    return { eventOrigin: parentOrigin, targetOrigin: parentOrigin };
  }
  throw new Error('Untrusted parent.');
}

// deep31440: the claimed parent= is just a query parameter — any
// site can frame this connector claiming to be the desktop app, an
// extension, or this origin, and the auto-execute below would fire
// an authenticator prompt on a page the user never chose. The real
// ancestors cannot be forged: when any of them is a cross-origin
// http(s) page, the ceremony runs only on a click of the connector
// button (and a parent 'start' message cannot trigger it either).
// Desktop (bw-desktop-file:/file:), extension, same-origin and
// top-level flows have no such ancestor and are unchanged; a file:
// parent was already click-only.
export function ancestorRequiresClick(ancestorOrigins, connectorOrigin) {
  if (!ancestorOrigins) return false;
  for (let index = 0; index < ancestorOrigins.length; index += 1) {
    const origin = normalizeAllowedOrigin(ancestorOrigins[index]);
    if (origin && origin !== connectorOrigin && (origin.startsWith('https://') || origin.startsWith('http://'))) return true;
  }
  return false;
}

function loadAllowedParentOrigins() {
  // deep49440 H1: hard-coded official extension origins only; no
  // bootstrap fetch (see OFFICIAL_EXTENSION_ORIGINS above).
  return OFFICIAL_EXTENSION_ORIGINS;
}

function browserErrorMessage(error) {
  return error?.message || String(error || 'WebAuthn failed.');
}

async function initializePage() {
  const button = document.getElementById('webauthn-button');
  if (!button) return;

  let request;
  let publicKey;
  let channel;
  let stopWebAuthn = false;
  let sentSuccess = false;
  let running = false;
  let ceremonyAbort = null;
  let clickOnly = false;

  const defaultText = 'Read security key';
  const awaitingDefaultText = 'Awaiting security key interaction...';

  function setButton(awaiting = false) {
    button.textContent = awaiting
      ? request?.awaitingText || awaitingDefaultText
      : request?.buttonText || defaultText;
    button.setAttribute('aria-disabled', awaiting ? 'true' : 'false');
    button.setAttribute('aria-busy', awaiting ? 'true' : 'false');
    button.onclick = awaiting ? null : () => void executeWebAuthn(true);
  }

  function post(message) {
    window.parent.postMessage(message, channel.targetOrigin);
  }

  function reportError(error) {
    if (channel) post(`error|${browserErrorMessage(error)}`);
    setButton(false);
  }

  // deep55440 F3: 'stop' must take effect during the ceremony, not
  // only before it. The parent can cancel while the authenticator
  // prompt is up (timeout, dialog closed); previously the pending
  // get() still resolved and its success was posted to a parent
  // that had already given up. Stop now aborts the ceremony via
  // AbortSignal (as the official connector does) and, where abort
  // is unsupported or loses the race, suppresses the result.
  // Only an explicit start/click clears a stop — the initial
  // auto-execute must not resurrect a ceremony already stopped.
  async function executeWebAuthn(explicit = false) {
    if (running || sentSuccess) return;
    if (stopWebAuthn && !explicit) {
      setButton(false);
      return;
    }
    stopWebAuthn = false;
    running = true;
    setButton(true);
    ceremonyAbort = typeof AbortController !== 'undefined' ? new AbortController() : null;
    try {
      const credential = await navigator.credentials.get({
        publicKey,
        ...(ceremonyAbort ? { signal: ceremonyAbort.signal } : {}),
      });
      if (stopWebAuthn || sentSuccess) return;
      if (!credential) throw new Error('No security key was selected.');
      post(`success|${buildCredentialData(credential)}`);
      sentSuccess = true;
    } catch (error) {
      // A stop-aborted ceremony is not an error to report back.
      if (stopWebAuthn || error?.name === 'AbortError') {
        setButton(false);
        return;
      }
      reportError(error);
    } finally {
      running = false;
      ceremonyAbort = null;
      if (stopWebAuthn && !sentSuccess) setButton(false);
    }
  }

  try {
    request = parseConnectorRequest(window.location.search);
    publicKey = normalizePublicKeyOptions(request.webauthnJson, window.location.hostname);
    channel = resolveParentChannel(request, window.location.origin, loadAllowedParentOrigins());
    clickOnly = request.parentProtocol === 'file:'
      || ancestorRequiresClick(window.location.ancestorOrigins, window.location.origin);
    setButton(false);
  } catch (error) {
    button.textContent = browserErrorMessage(error);
    button.setAttribute('aria-disabled', 'true');
    return;
  }

  if (!navigator.credentials || typeof navigator.credentials.get !== 'function' || !window.PublicKeyCredential) {
    reportError(new Error('WebAuthn is not supported in this browser.'));
    return;
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window.parent || event.origin !== channel.eventOrigin) return;
    if (event.data === 'stop') {
      stopWebAuthn = true;
      try { ceremonyAbort?.abort(); } catch (_error) { /* result suppression still applies */ }
      if (!running) setButton(false);
    } else if (event.data === 'start' && stopWebAuthn) {
      // deep2760/deep31440: a file: parent, or any real cross-origin
      // https ancestor behind a claimed parent, must not trigger
      // the authenticator without a click on the connector button.
      if (clickOnly) {
        stopWebAuthn = false;
        setButton(false);
      } else {
        void executeWebAuthn(true);
      }
    }
  });

  post('info|ready');
  const isSafari = navigator.userAgent.includes(' Safari/') && !navigator.userAgent.includes('Chrome');
  // deep2760: any local file can embed this connector with a file:
  // parent, so that parent never auto-executes — the user clicks the
  // connector button. The bw-desktop-file: and extension parents keep
  // the official auto-execute flow. deep31440: same click-only rule
  // when a real cross-origin https ancestor sits behind the claim.
  if (!isSafari && !clickOnly) void executeWebAuthn();
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => void initializePage(), { once: true });
  } else {
    void initializePage();
  }
}
