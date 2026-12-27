import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

// deep37440 batch 3a (frontend):
// - SendsPage: saving an edit whose Send was deleted by another
//   client (selectedSend gone after sync) keeps the draft in the
//   editor and notifies, instead of falling through both save
//   branches and silently clearing the draft.
// - VaultPage: the three menu Escape handlers (create / sort /
//   folder-sort) only act when their own menu is open, so a closed
//   menu cannot steal focus from whatever Escape was meant for.

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('SendsPage saveDraft: deleted-elsewhere Send keeps draft and notifies', () => {
  const page = read('webapp/src/components/SendsPage.tsx');
  const start = page.indexOf('async function saveDraft()');
  const end = page.indexOf('async function removeSend(', start);
  assert.ok(start >= 0 && end > start, 'saveDraft located');
  const save = page.slice(start, end);

  const guard = save.indexOf('if (!isCreating && !selectedSend) {');
  assert.ok(guard >= 0, 'deleted-elsewhere guard present');

  // The guard runs before any save work or editor teardown, so the
  // draft, editing state and baseline all survive the save attempt.
  for (const marker of [
    'saveInFlightRef.current = true;',
    'props.onCreate(draft, autoCopyLink)',
    'props.onUpdate(selectedSend, draft, autoCopyLink',
    'draftBaselineRef.current = null;',
    'setIsEditing(false);',
    'setDraft(null);',
  ]) {
    const at = save.indexOf(marker);
    assert.ok(at > guard, `${marker} only after the guard`);
  }

  // Inside the guard block itself: notify + return, no clearing.
  const guardBlock = save.slice(guard, save.indexOf("if (!draft.name.trim())", guard));
  assert.ok(
    guardBlock.indexOf("props.onNotify('error', t('txt_send_deleted'));") >= 0,
    'user is told the Send was deleted',
  );
  assert.ok(guardBlock.indexOf('return;') >= 0, 'guard returns without saving');
  assert.equal(guardBlock.indexOf('setDraft(null)'), -1, 'draft not cleared');
  assert.equal(guardBlock.indexOf('setIsEditing(false)'), -1, 'editor stays open');
  assert.equal(guardBlock.indexOf('setIsCreating(false)'), -1, 'create/edit mode untouched');
});

test('VaultPage menus: Escape only handled by the open menu', () => {
  const page = read('webapp/src/components/VaultPage.tsx');

  // No unguarded Escape handler remains anywhere in the page.
  assert.equal(
    page.indexOf("if (event.key !== 'Escape') return;"),
    -1,
    'no Escape handler without an open-state check',
  );

  const menus = [
    ['createMenuOpen', 'createMenuRef', 'setCreateMenuOpen'],
    ['sortMenuOpen', 'sortMenuRef', 'setSortMenuOpen'],
    ['folderSortMenuOpen', 'folderSortMenuRef', 'setFolderSortMenuOpen'],
  ] as const;

  for (const [open, ref, setOpen] of menus) {
    const guarded = `if (event.key !== 'Escape' || event.isComposing || !${open}) return;`;
    const at = page.indexOf(guarded);
    assert.ok(at >= 0, `${open}: Escape handler checks open state first`);
    assert.equal(page.indexOf(guarded, at + 1), -1, `${open}: exactly one such handler`);

    // Focus restore + close happen only after that check.
    const focus = page.indexOf(`${ref}.current?.querySelector<HTMLButtonElement>('button')?.focus();`, at);
    const close = page.indexOf(`${setOpen}(false);`, at);
    assert.ok(focus > at && close > focus, `${open}: focus/close gated behind the check`);

    // The effect re-subscribes when the open state flips, so the
    // handler closure never reads a stale open flag.
    assert.ok(page.indexOf(`}, [${open}]);`) >= 0, `${open}: effect depends on open state`);
  }

  // All three Escape handlers are accounted for by the checks above.
  const escapeHandlers = page.match(/event\.key !== 'Escape'/g) ?? [];
  assert.equal(escapeHandlers.length, 3, 'exactly three menu Escape handlers');
});
