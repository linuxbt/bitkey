import assert from 'node:assert/strict';
import test from 'node:test';
import {
  parseCsv,
  parseCsvRows,
  parseSerializedUris,
} from '../webapp/src/lib/import-format-shared';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import { parseKeePassXml } from '../webapp/src/lib/import-formats-csv-misc';
import { handleCreateCipher } from '../src/handlers/ciphers';
import { handleCiphersImport } from '../src/handlers/import';
import { findSendAliasConflict } from '../src/handlers/sends-shared';
import type { Env } from '../src/types';

// deep115440 batch 8 (parsers): unclosed CSV quotes at EOF refuse
// loudly in both CSV parsers; KeePass history/tombstone counts
// come from the DOM (not raw-text regex), direct-children lookup
// replaces descendant scans, and group nesting is capped at 100;
// deeply nested JSON is refused with 400 before any recursive
// JSON.stringify (import idempotency hash, cipher unwrap alias
// comparison, Send alias comparison) can stack-overflow into 500.

test('batch8-1: unclosed quoted field at EOF throws in both CSV parsers', () => {
  // Main row parser (parseCsv / parseCsvRows share it).
  assert.throws(
    () => parseCsv('name,password\nSite,"s3cret'),
    /unclosed quoted field/);
  assert.throws(
    () => parseCsvRows('name,password\nSite,"s3cret\nOther,plain'),
    /unclosed quoted field/);
  // EOF right after an escaped quote is still inside the field.
  assert.throws(
    () => parseCsv('name,password\nSite,"s3""cret'),
    /unclosed quoted field/);
  // Through the dispatcher: a truncated Chrome export refuses
  // instead of importing the partial password as success.
  assert.throws(
    () => parseImportPayloadBySource(
      'chrome',
      'name,url,username,password\nSite,https://example.com,alice,"s3cret'),
    /unclosed quoted field/);

  // Nested one-row parser behind the serialized URI list.
  assert.throws(
    () => parseSerializedUris('"https://example.com'),
    /unclosed quoted field/);
  assert.throws(
    () => parseSerializedUris(
      '"https://example.com","https://example.org'),
    /unclosed quoted field/);

  // Closed quotes, doubled quotes, embedded newlines and
  // mid-field quotes (literal, never opening a field) still parse.
  const rows = parseCsv(
    'name,password,note\nSite,"s3""cret","line1\nline2"\nOther,ab"cd,plain');
  assert.equal(rows.length, 2);
  assert.equal(rows[0].password, 's3"cret');
  assert.equal(rows[0].note, 'line1\nline2');
  assert.equal(rows[1].password, 'ab"cd');
  assert.deepEqual(
    parseSerializedUris('"https://example.com/a,b","https://example.org"'),
    ['https://example.com/a,b', 'https://example.org']);
});

// Minimal DOMParser stand-in: element trees with
// tagName/children/parentNode/textContent/getAttribute and the
// querySelector(All) shapes the KeePass paths use (descendant
// first segment, child combinators after it, :scope).
class XmlElement {
  children: XmlElement[] = [];
  parentNode: XmlElement | null = null;
  private text = '';
  constructor(
    public tagName: string,
    private attrs: Record<string, string> = {},
  ) {}
  append(child: XmlElement | string): void {
    if (typeof child === 'string') { this.text += child; return; }
    child.parentNode = this;
    this.children.push(child);
  }
  get textContent(): string {
    return this.text + this.children.map((c) => c.textContent).join('');
  }
  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null;
  }
  private descendants(): XmlElement[] {
    const out: XmlElement[] = [];
    const stack = [...this.children].reverse();
    while (stack.length) {
      const el = stack.pop() as XmlElement;
      out.push(el);
      for (let i = el.children.length - 1; i >= 0; i--) {
        stack.push(el.children[i]);
      }
    }
    return out;
  }
  querySelectorAll(selector: string): XmlElement[] {
    const parts = selector.split('>').map((p) => p.trim());
    let current: XmlElement[] = [this];
    parts.forEach((part, index) => {
      const next: XmlElement[] = [];
      for (const base of current) {
        if (part === ':scope') { next.push(base); continue; }
        const pool = index === 0 ? base.descendants() : base.children;
        next.push(...pool.filter((el) => el.tagName === part));
      }
      current = next;
    });
    return current;
  }
  querySelector(selector: string): XmlElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

function installDomParser(): void {
  const decode = (s: string) => s
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  class ShimDOMParser {
    parseFromString(xml: string): XmlElement {
      const root = new XmlElement('#document');
      const stack: XmlElement[] = [root];
      const tokenRe = /<!\[CDATA\[([\s\S]*?)\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<(\/?)([A-Za-z0-9_.-]+)((?:\s+[A-Za-z0-9_.-]+="[^"]*")*)\s*(\/?)>|([^<]+)/g;
      let m: RegExpExecArray | null;
      while ((m = tokenRe.exec(xml)) !== null) {
        if (m[1] !== undefined) { stack[stack.length - 1].append(m[1]); continue; }
        if (m[6] !== undefined) { stack[stack.length - 1].append(decode(m[6])); continue; }
        if (m[3] === undefined) continue;
        if (m[2] === '/') { stack.pop(); continue; }
        const attrs: Record<string, string> = {};
        for (const a of (m[4] || '').matchAll(/([A-Za-z0-9_.-]+)="([^"]*)"/g)) {
          attrs[a[1]] = decode(a[2]);
        }
        const el = new XmlElement(m[3], attrs);
        stack[stack.length - 1].append(el);
        if (m[5] !== '/') stack.push(el);
      }
      return root;
    }
  }
  (globalThis as Record<string, unknown>).DOMParser = ShimDOMParser;
}

test('batch8-2: KeePass history/tombstones counted on the DOM, not raw text', () => {
  installDomParser();
  const payload = parseImportPayloadBySource('keepass_xml', `<?xml version="1.0"?>
<KeePassFile><Meta><RecycleBinUUID>bin-uuid</RecycleBinUUID></Meta>
<Root><Group><UUID>root-uuid</UUID><Name>Root</Name>
<!-- <History><Entry></Entry></History> <DeletedObject> -->
<Entry><UUID>e1</UUID>
<String><Key>Title</Key><Value>Site</Value></String>
<String><Key>UserName</Key><Value>alice</Value></String>
<String><Key>Password</Key><Value>s3cret</Value></String>
<String><Key>Notes</Key><Value><![CDATA[<History><Entry></Entry></History><DeletedObject>]]></Value></String>
<CustomData><String><Key>Title</Key><Value>Not The Title</Value></String></CustomData>
<History><Entry><UUID>h1</UUID></Entry><Entry><UUID>h2</UUID></Entry></History>
</Entry>
<Entry><UUID>e2</UUID>
<String><Key>Title</Key><Value>Other</Value></String>
<History data-x="1"><Entry><UUID>h3</UUID></Entry></History>
</Entry>
</Group>
<DeletedObjects>
<DeletedObject><UUID>d1</UUID></DeletedObject>
<DeletedObject/>
</DeletedObjects>
</Root></KeePassFile>`);
  // Only the two real entries import; the CustomData Title is a
  // preserved field, never the entry name (direct children only).
  assert.equal(payload.ciphers.length, 2);
  assert.equal((payload.ciphers[0] as any).name, 'Site');
  // 2 + 1 real history versions; CDATA/comment tag text is not
  // history, and the attributed History element still counts.
  assert.equal(payload.droppedHistoryCount, 3);
  // Both tombstones count, the self-closing one too; CDATA and
  // comment copies do not.
  assert.equal(payload.skippedCount, 2);
});

test('batch8-3: KeePass group nesting capped at 100 levels', () => {
  installDomParser();
  const nested = (levels: number) => {
    let xml = '<?xml version="1.0"?><KeePassFile><Root><Group>'
      + '<UUID>root-uuid</UUID><Name>Root</Name>';
    for (let i = 0; i < levels; i++) {
      xml += `<Group><Name>g${i}</Name>`;
    }
    xml += '<Entry><String><Key>Title</Key><Value>Deep</Value></String></Entry>';
    for (let i = 0; i < levels; i++) xml += '</Group>';
    return xml + '</Group></Root></KeePassFile>';
  };
  const ok = parseKeePassXml(nested(50));
  assert.equal(ok.ciphers.length, 1);
  assert.equal((ok.ciphers[0] as any).name, 'Deep');
  assert.throws(() => parseKeePassXml(nested(150)), /nested too deeply/);
});

// Raw JSON text nested `levels` deep, built iteratively: the
// object form cannot be JSON.stringify-ed by the test itself at
// these depths, which is exactly the server-side failure mode.
const deepJson = (levels: number) =>
  '{"a":'.repeat(levels) + '1' + '}'.repeat(levels);
const stubEnv = { DB: {} } as unknown as Env;
const rawRequest = (path: string, body: string) => new Request(
  `https://vault.test${path}`,
  { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });

test('batch8-4: import refuses deep ciphers with 400 before the idempotency hash', async () => {
  // No Idempotency-Key header: the body-hash path is the one
  // that used to stack-overflow inside JSON.stringify.
  const deep = await handleCiphersImport(
    rawRequest('/api/ciphers/import',
      '{"folders":[],"folderRelationships":[],"ciphers":['
      + `{"type":1,"name":"x","extra":${deepJson(5000)}}]}`),
    stubEnv, 'owner');
  assert.equal(deep.status, 400);
  assert.ok((await deep.text()).indexOf('nested too deeply') >= 0);

  // Moderately over the shape cap (32) is the same plain 400,
  // and an over-wide cipher trips the field cap the same way.
  const overCap = await handleCiphersImport(
    rawRequest('/api/ciphers/import',
      '{"folders":[],"folderRelationships":[],"ciphers":['
      + `{"type":1,"name":"x","extra":${deepJson(64)}}]}`),
    stubEnv, 'owner');
  assert.equal(overCap.status, 400);

  const wide: Record<string, number> = {};
  for (let i = 0; i < 9000; i++) wide[`k${i}`] = i;
  const overWide = await handleCiphersImport(
    rawRequest('/api/ciphers/import', JSON.stringify({
      folders: [], folderRelationships: [],
      ciphers: [{ type: 1, name: 'x', extra: wide }],
    })),
    stubEnv, 'owner');
  assert.equal(overWide.status, 400);
  assert.ok((await overWide.text()).indexOf('too many fields') >= 0);
});

test('batch8-5: cipher unwrap alias comparison refuses deep pairs with 400', async () => {
  const deep = deepJson(5000);
  const res = await handleCreateCipher(
    rawRequest('/api/ciphers', `{"cipher":${deep},"Cipher":${deep}}`),
    stubEnv, 'owner');
  assert.equal(res.status, 400);
  assert.ok((await res.text()).indexOf('nested too deeply') >= 0);

  // Ordinary conflicting wrappers keep their original refusal.
  const conflict = await handleCreateCipher(
    rawRequest('/api/ciphers',
      '{"cipher":{"type":1},"Cipher":{"type":2}}'),
    stubEnv, 'owner');
  assert.equal(conflict.status, 400);
  assert.ok(
    (await conflict.text()).indexOf('Conflicting values for cipher') >= 0);
});

test('batch8-6: Send alias comparison treats unstringifiable pairs as conflicts', () => {
  let deep: unknown = 1;
  for (let i = 0; i < 5000; i++) deep = { a: deep };
  // Identical by reference, but the comparison cannot prove it
  // without stringifying — conflict (caller answers 400), not a
  // RangeError escaping as a 500.
  assert.equal(findSendAliasConflict({ name: deep, Name: deep }), 'name');
  assert.equal(
    findSendAliasConflict({ text: { text: deep, Text: deep } }),
    'text.text');
  // Ordinary pairs keep their semantics.
  assert.equal(findSendAliasConflict({ name: 'x', Name: 'x' }), null);
  assert.equal(findSendAliasConflict({ name: 'x', Name: 'y' }), 'name');
  assert.equal(
    findSendAliasConflict({ text: { text: 'x', Text: 'x' } }), null);
});
