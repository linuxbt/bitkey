import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// deep115440 batch 4: frontend reveal-flash gates. Reveal state used
// to reset in effects, so a value/context/vault/link switch painted
// the new secret (or the previous Send) for one frame before the
// effect re-masked it. Each reveal is now bound to a snapshot taken
// when it was revealed and judged during render, like VaultPage's
// revealCurrent. No headless UI harness exists, so source anchors
// pin the wiring and the mirrored predicates pin the semantics.

const read = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('SecretInput: visible is the render-time (value, identity) snapshot gate', () => {
  const page = read('webapp/src/components/SecretInput.tsx');

  // The boolean reveal state is gone; only the snapshot is stored.
  assert.equal(page.indexOf('useState(false)'), -1, 'no raw boolean reveal state');
  assert.match(page, /const \[revealSnapshot, setRevealSnapshot\] = useState<\{/);
  assert.match(
    page,
    /const visible = !!revealSnapshot\s+&& revealSnapshot\.identity === identity\s+&& \(value === revealSnapshot\.value\s+\|\| \(value !== null && value === revealSnapshot\.typedValue\)\);/,
    'visible judged during render against the reveal snapshot',
  );
  // Reveal stamps the current snapshot; typing while revealed moves
  // only the typed value, so typing stays revealed but an external
  // value (or a controlled transform) is masked on its first frame.
  assert.match(page, /setRevealSnapshot\(next \? \{ value, typedValue: value, identity \} : null\)/);
  assert.match(page, /if \(visible\) \{\s+setRevealSnapshot\(\(current\) => \(current \? \{ \.\.\.current, typedValue: next \} : current\)\);/);
  // The input type and the eye button read the gated value, and the
  // gate is computed before the JSX that paints it.
  assert.ok(page.indexOf('const visible =') < page.indexOf("type={visible ? 'text' : 'password'}"));
  assert.match(page, /aria-pressed=\{visible\} onClick=\{\(\) => setVisible\(!visible\)\}/);
  // The effect resets remain as stored-state cleanup (deep1320 /
  // deep37440 semantics unchanged).
  assert.ok(page.indexOf('if (value !== lastTypedRef.current)') >= 0);
  assert.ok(page.indexOf('identityRef.current !== identity') >= 0);
});

test('SecretInput gate semantics: new value or identity masks, typing does not', () => {
  type Snapshot = { value: string | null; typedValue: string | null; identity: string } | null;
  const visible = (snap: Snapshot, value: string | null, identity: string) => !!snap
    && snap.identity === identity
    && (value === snap.value || (value !== null && value === snap.typedValue));

  const revealed = { value: 'old-secret', typedValue: 'old-secret', identity: 'a' };
  assert.equal(visible(revealed, 'old-secret', 'a'), true, 'same secret stays revealed');
  assert.equal(visible(revealed, 'new-secret', 'a'), false, 'external value masked first frame');
  assert.equal(visible(revealed, 'old-secret', 'b'), false, 'identity switch masked even if value matches');
  assert.equal(visible(revealed, null, 'a'), false, 'controlled -> uncontrolled masked');
  assert.equal(visible(null, 'old-secret', 'a'), false, 'never revealed stays masked');
  // Typing while revealed updates typedValue only.
  const typed = { ...revealed, typedValue: 'old-secret!' };
  assert.equal(visible(typed, 'old-secret!', 'a'), true, 'typed value stays revealed');
  assert.equal(visible(typed, 'OLD-SECRET!', 'a'), false, 'parent transform re-masks');
  // Revealed while uncontrolled/empty: typing stays revealed, a
  // controlled echo of the typed value stays revealed, but a value
  // appearing from elsewhere is a different secret.
  const empty = { value: null, typedValue: null, identity: 'a' };
  assert.equal(visible(empty, null, 'a'), true, 'uncontrolled typing stays revealed');
  assert.equal(visible({ ...empty, typedValue: 'mine' }, 'mine', 'a'), true, 'controlled echo of typed value');
  assert.equal(visible(empty, 'theirs', 'a'), false, 'value appearing where none was masked');
});

test('AuthViews: show is the render-time (value, resetKey) snapshot gate', () => {
  const page = read('webapp/src/components/AuthViews.tsx');
  const field = page.indexOf('function PasswordField(');
  const fieldBody = page.slice(field, page.indexOf('function OfflineModeNotice(', field));

  assert.equal(fieldBody.indexOf('useState(false)'), -1, 'no raw boolean reveal state');
  assert.match(
    fieldBody,
    /const show = !!revealSnapshot\s+&& revealSnapshot\.resetKey === props\.resetKey\s+&& revealSnapshot\.value === props\.value;/,
    'show judged during render against the reveal snapshot',
  );
  assert.match(fieldBody, /setRevealSnapshot\(next \? \{ value: props\.value, resetKey: props\.resetKey \} : null\)/);
  assert.match(fieldBody, /if \(show\) setRevealSnapshot\(\{ value: next, resetKey: props\.resetKey \}\);/);
  assert.ok(fieldBody.indexOf('const show =') < fieldBody.indexOf("type={show ? 'text' : 'password'}"));
  assert.match(fieldBody, /aria-pressed=\{show\}\s+onClick=\{\(\) => setShow\(!show\)\}/);
  // Effect cleanup from deep37440 remains.
  assert.ok(fieldBody.indexOf('setShow(false);') >= 0);
  assert.ok(fieldBody.indexOf('props.value !== lastTypedRef.current') >= 0);
});

test('AuthViews gate semantics: context or external value switch masks first frame', () => {
  type Snapshot = { value: string; resetKey: string } | null;
  const show = (snap: Snapshot, value: string, resetKey: string) => !!snap
    && snap.resetKey === resetKey
    && snap.value === value;

  const login = { value: 'pw', resetKey: 'login' };
  assert.equal(show(login, 'pw', 'login'), true);
  assert.equal(show(login, 'pw', 'register'), false, 'same value, new context masked');
  assert.equal(show(login, '', 'login'), false, 'parent cleared after submit masked');
  assert.equal(show(login, 'other-account-pw', 'locked'), false, 'unlock password masked');
  assert.equal(show({ value: 'pw!', resetKey: 'login' }, 'pw!', 'login'), true, 'typing stays revealed');
});

test('PasswordSecurityPage: revealed ids are fingerprint-gated during render', () => {
  const page = read('webapp/src/components/PasswordSecurityPage.tsx');

  assert.equal(page.indexOf('setRevealedPasswordIds'), -1, 'no unbound revealed-ids setter left');
  assert.match(
    page,
    /const revealedPasswordIds = revealedState\.fingerprint === fingerprint \? revealedState\.ids : new Set<string>\(\);/,
    'revealed ids judged during render against the current fingerprint',
  );
  // Every write stamps the fingerprint it belongs to: effect reset,
  // reveal (incl. late reprompt callbacks), hide, toggle-all, scan.
  const stamps = page.match(/fingerprint, ids:/g) ?? [];
  assert.ok(stamps.length >= 4, `all revealed writes stamp the fingerprint (got ${stamps.length})`);
  assert.match(page, /ids: new Set\(current\.fingerprint === fingerprint \? current\.ids : \[\]\)\.add\(cipherId\)/);
  // The rendered password still goes through the gated set.
  assert.match(
    page,
    /const passwordVisible = revealedPasswordIds\.has\(item\.cipherId\) && !!cipher && reprompt\.isSatisfied\(cipher\);/,
  );
  assert.ok(page.indexOf('const revealedPasswordIds =') < page.indexOf('const passwordVisible ='));
});

test('PasswordSecurity gate semantics: vault change masks until re-revealed', () => {
  const gated = (state: { fingerprint: string; ids: Set<string> }, fingerprint: string) =>
    state.fingerprint === fingerprint ? state.ids : new Set<string>();
  const revealed = { fingerprint: 'fp1', ids: new Set(['c1']) };
  assert.equal(gated(revealed, 'fp1').has('c1'), true, 'same vault stays revealed');
  assert.equal(gated(revealed, 'fp2').has('c1'), false, 'rotated vault masked first frame');
});

test('PublicSendPage: sendData is accessId-gated during render', () => {
  const page = read('webapp/src/components/PublicSendPage.tsx');

  assert.match(
    page,
    /const sendData = sendState\.accessId === props\.accessId \? sendState\.data : null;/,
    'sendData judged during render against the current accessId',
  );
  // The raw stored data is read only by that gate; every render and
  // download path reads the gated sendData.
  const rawReads = page.match(/sendState\.data/g) ?? [];
  assert.equal(rawReads.length, 1, 'sendState.data read only by the gate');
  // Every write stamps the accessId of the render that started it,
  // so a late result for the old link is gated out under the new one.
  assert.match(page, /const setSendData = \(data: PublicSendData \| null\) => \{\s+setSendState\(\{ accessId: props\.accessId, data \}\);/);
  assert.equal(page.indexOf('useState<PublicSendData | null>'), -1, 'no unbound sendData state left');
  // The switch frame renders as loading, not the old link's form,
  // unavailable note, error or NotFound page.
  assert.match(page, /const effectiveLoading = loading \|\| sendState\.accessId !== props\.accessId;/);
  for (const fragment of [
    'if (!effectiveLoading && notFound) {',
    '{effectiveLoading && <p className="muted">',
    '{!effectiveLoading && needPassword && (',
    '{!effectiveLoading && sendData && (',
    '{!effectiveLoading && !sendData && !needPassword && !error && (',
    '{!!error && !effectiveLoading &&',
  ]) {
    assert.ok(page.indexOf(fragment) >= 0, `switch frame gated: ${fragment}`);
  }
  assert.ok(page.indexOf('const sendData =') < page.indexOf('title={sendData ?'));
});

test('PublicSend gate semantics: previous link never renders under the new one', () => {
  const gated = <T,>(state: { accessId: string; data: T | null }, accessId: string) =>
    state.accessId === accessId ? state.data : null;
  const loaded = { accessId: 'link-a', data: { decText: 'secret-a' } };
  assert.equal(gated(loaded, 'link-a')?.decText, 'secret-a');
  assert.equal(gated(loaded, 'link-b'), null, 'old Send masked on the switch frame');
  assert.equal(gated({ accessId: 'link-b', data: null }, 'link-b'), null);
});
