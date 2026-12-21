import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { hasBackupSlotBetween, isBackupDueNow } from '../src/services/backup-config';
import { contentDispositionAttachment } from '../src/utils/content-disposition';

// ---------------------------------------------------------------------------
// Scheduled backup catch-up: missing the old 5-minute window (cron delay,
// runner lease held by a long manual backup/restore) must not drop the slot.
// Due runs from a slot's start until the next slot; one attempt per slot.
// ---------------------------------------------------------------------------

function destination(
  runtime: Record<string, unknown> = {},
  schedule: Record<string, unknown> = {}
) {
  return {
    id: 'dest',
    schedule: {
      enabled: true, intervalHours: 24, startTime: '03:00', timezone: 'UTC', retentionCount: 30,
      ...schedule,
    },
    runtime: {
      lastAttemptAt: null, lastAttemptLocalDate: null, lastSuccessAt: null,
      lastErrorAt: null, lastErrorMessage: null, lastUploadedFileName: null,
      lastUploadedSizeBytes: null, lastUploadedDestination: null,
      ...runtime,
    },
  } as any;
}

test('a slot missed by more than 5 minutes is still due until the next slot', () => {
  // Yesterday's slot consumed; today's 03:00 slot not yet attempted.
  const dest = destination({
    lastAttemptAt: '2026-12-20T03:01:00.000Z',
    lastSuccessAt: '2026-12-20T03:04:00.000Z',
  });
  // Inside the old window, just past it, hours late, and just before the
  // next slot: all due (cron delay / lease contention catch-up).
  assert.equal(isBackupDueNow(dest, new Date('2026-12-21T03:02:00Z')), true);
  assert.equal(isBackupDueNow(dest, new Date('2026-12-21T03:06:00Z')), true);
  assert.equal(isBackupDueNow(dest, new Date('2026-12-21T09:30:00Z')), true);
  assert.equal(isBackupDueNow(dest, new Date('2026-12-22T02:59:59Z')), true);
  // Before today's slot, yesterday's consumed slot is not re-run.
  assert.equal(isBackupDueNow(dest, new Date('2026-12-21T02:59:59Z')), false);
});

test('a late attempt consumes the missed slot exactly once; next slot unaffected', () => {
  // Catch-up attempt at 09:30 for the 03:00 slot fails.
  const failedLate = destination({
    lastAttemptAt: '2026-12-21T09:30:00.000Z',
    lastErrorAt: '2026-12-21T09:31:00.000Z',
    lastErrorMessage: 'boom',
    lastSuccessAt: '2026-12-20T03:04:00.000Z',
  });
  // No busy-loop retry on later ticks for the same slot...
  assert.equal(isBackupDueNow(failedLate, new Date('2026-12-21T09:35:00Z')), false);
  assert.equal(isBackupDueNow(failedLate, new Date('2026-12-22T02:59:59Z')), false);
  // ...and the in-invocation guard agrees the slot is consumed.
  assert.equal(
    hasBackupSlotBetween(failedLate, new Date('2026-12-21T09:30:00Z'), new Date('2026-12-21T10:00:00Z')),
    false
  );
  // The next slot runs on schedule.
  assert.equal(isBackupDueNow(failedLate, new Date('2026-12-22T03:00:00Z')), true);

  // A late success consumes the slot the same way.
  const succeededLate = destination({
    lastAttemptAt: '2026-12-21T09:30:00.000Z',
    lastSuccessAt: '2026-12-21T09:33:00.000Z',
  });
  assert.equal(isBackupDueNow(succeededLate, new Date('2026-12-21T12:00:00Z')), false);
  assert.equal(isBackupDueNow(succeededLate, new Date('2026-12-22T03:01:00Z')), true);
});

test('attempts before a slot do not consume it; manual runs after it do', () => {
  // Manual run at 02:59, before the 03:00 slot: slot still due.
  const manualBefore = destination({ lastAttemptAt: '2026-12-21T02:59:00.000Z', lastSuccessAt: '2026-12-21T02:59:30.000Z' });
  assert.equal(isBackupDueNow(manualBefore, new Date('2026-12-21T03:06:00Z')), true);
  // Manual run at 08:00 satisfies the missed 03:00 slot.
  const manualAfter = destination({ lastAttemptAt: '2026-12-21T08:00:00.000Z', lastSuccessAt: '2026-12-21T08:02:00.000Z' });
  assert.equal(isBackupDueNow(manualAfter, new Date('2026-12-21T09:00:00Z')), false);
});

test('hourly schedule: overnight gap catches up the last evening slot', () => {
  // Slots 03:00..23:00 daily; at 02:30 the most recent slot is yesterday 23:00.
  const missedEvening = destination(
    { lastAttemptAt: '2026-12-21T22:01:00.000Z', lastSuccessAt: '2026-12-21T22:02:00.000Z' },
    { intervalHours: 1 }
  );
  assert.equal(isBackupDueNow(missedEvening, new Date('2026-12-22T02:30:00Z')), true);
  const doneEvening = destination(
    { lastAttemptAt: '2026-12-21T23:01:00.000Z', lastSuccessAt: '2026-12-21T23:02:00.000Z' },
    { intervalHours: 1 }
  );
  assert.equal(isBackupDueNow(doneEvening, new Date('2026-12-22T02:30:00Z')), false);
  assert.equal(isBackupDueNow(doneEvening, new Date('2026-12-22T03:06:00Z')), true);
});

test('catch-up respects the schedule timezone and the enabled flag', () => {
  // 03:00 Asia/Singapore == 19:00Z the previous UTC day.
  const dest = destination(
    { lastAttemptAt: '2026-12-20T19:01:00.000Z', lastSuccessAt: '2026-12-20T19:03:00.000Z' },
    { timezone: 'Asia/Singapore' }
  );
  assert.equal(isBackupDueNow(dest, new Date('2026-12-21T18:59:00Z')), false);
  assert.equal(isBackupDueNow(dest, new Date('2026-12-21T19:06:00Z')), true);
  assert.equal(isBackupDueNow(dest, new Date('2026-12-22T10:00:00Z')), true);

  const disabled = destination({}, { enabled: false });
  assert.equal(isBackupDueNow(disabled, new Date('2026-12-21T09:30:00Z')), false);
});

test('a newly enabled destination with no attempt history is due immediately', () => {
  assert.equal(isBackupDueNow(destination({}), new Date('2026-12-21T12:00:00Z')), true);
  assert.equal(isBackupDueNow(destination({}), new Date('2026-12-21T01:00:00Z')), true);
});

// ---------------------------------------------------------------------------
// Download file names: non-ASCII attachment/Send/backup names must produce
// a valid RFC 5987 header instead of throwing (500) in the Headers ctor.
// ---------------------------------------------------------------------------

function parseDisposition(header: string) {
  const ascii = header.match(/filename="([^"]*)"/)?.[1];
  const encoded = header.match(/filename\*=UTF-8''([^;]+)/)?.[1];
  assert.ok(ascii !== undefined, `ascii filename present: ${header}`);
  assert.ok(encoded !== undefined, `filename* present: ${header}`);
  // The whole header must be printable ASCII so Headers accepts it.
  assert.match(header, /^[\x20-\x7E]+$/);
  assert.doesNotThrow(() => new Headers({ 'Content-Disposition': header }));
  return { ascii, decoded: decodeURIComponent(encoded) };
}

test('non-ASCII attachment and Send file names encode as filename* with ASCII fallback', () => {
  const chinese = parseDisposition(contentDispositionAttachment('身份证扫描件.pdf'));
  assert.equal(chinese.decoded, '身份证扫描件.pdf');
  assert.equal(chinese.ascii, 'attachment.pdf');

  const mixed = parseDisposition(contentDispositionAttachment('报告 report 2026.xlsx', 'send-file'));
  assert.equal(mixed.decoded, '报告 report 2026.xlsx');
  assert.equal(mixed.ascii, '__ report 2026.xlsx');

  const emoji = parseDisposition(contentDispositionAttachment('🎉 party 🎉.png'));
  assert.equal(emoji.decoded, '🎉 party 🎉.png');
  assert.match(emoji.ascii, /^[ -~]+$/);

  const backup = parseDisposition(contentDispositionAttachment('备份_2026.zip', 'bitkey_backup.zip'));
  assert.equal(backup.decoded, '备份_2026.zip');
  assert.equal(backup.ascii, '___2026.zip');
});

test('plain ASCII names round-trip unchanged', () => {
  const plain = parseDisposition(contentDispositionAttachment('bitkey_backup_20261221_030000_abc12.zip', 'bitkey_backup.zip'));
  assert.equal(plain.ascii, 'bitkey_backup_20261221_030000_abc12.zip');
  assert.equal(plain.decoded, 'bitkey_backup_20261221_030000_abc12.zip');
});

test('header injection and pathological names cannot break the header', () => {
  const injected = parseDisposition(contentDispositionAttachment('evil"\r\nSet-Cookie: x.pdf'));
  assert.equal(injected.decoded, 'evil___Set-Cookie: x.pdf');
  assert.ok(!injected.ascii.includes('"'));

  const pathy = parseDisposition(contentDispositionAttachment('../../etc/passwd'));
  assert.equal(pathy.decoded, '.._.._etc_passwd');

  // Lone surrogates would make encodeURIComponent throw.
  const surrogate = parseDisposition(contentDispositionAttachment('bad\uD800name.txt'));
  assert.equal(surrogate.decoded, 'bad_name.txt');

  // RFC 5987 attr-char exclusions are percent-encoded in filename*.
  const specials = parseDisposition(contentDispositionAttachment("it's (final)*.txt"));
  assert.equal(specials.decoded, "it's (final)*.txt");

  // Empty / missing names use the caller fallback.
  assert.equal(parseDisposition(contentDispositionAttachment('')).decoded, 'attachment');
  assert.equal(parseDisposition(contentDispositionAttachment(null, 'send-file')).decoded, 'send-file');
  assert.equal(parseDisposition(contentDispositionAttachment(undefined, 'bitkey_backup.zip')).ascii, 'bitkey_backup.zip');

  // Over-long names are capped, extension preserved, header still valid.
  const long = parseDisposition(contentDispositionAttachment(`${'长'.repeat(400)}.pdf`));
  assert.ok(long.decoded.length <= 255);
  assert.ok(long.decoded.endsWith('.pdf'));
});

test('every Content-Disposition site in src/ uses the shared helper', () => {
  const srcDir = join(process.cwd(), 'src');
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.name.endsWith('.ts')) files.push(path);
    }
  };
  walk(srcDir);

  const sites = files.filter((file) => readFileSync(file, 'utf8').includes("'Content-Disposition':"));
  assert.ok(sites.length >= 3, `expected download sites, got ${sites.length}`);
  for (const file of sites) {
    const source = readFileSync(file, 'utf8');
    assert.match(
      source,
      /from '\.\.\/utils\/content-disposition'/,
      `${file} must import the shared content-disposition helper`
    );
    assert.ok(
      !source.includes('filename="'),
      `${file} must not hand-build a filename= header value`
    );
  }
});
