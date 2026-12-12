import assert from 'node:assert/strict';
import test from 'node:test';
import { buildFolderTree, flattenFolderTree } from '../webapp/src/lib/folder-tree';
import type { Folder } from '../webapp/src/lib/types';

const folder = (id: string, name: string): Folder => ({ id, name, decName: name });

test('nested folders retain their IDs and follow existing parents', () => {
  const tree = buildFolderTree([folder('root', 'Work'), folder('child', 'Work/Team'), folder('leaf', 'Work/Team/Secrets')]);
  assert.deepEqual(flattenFolderTree(tree, new Set()).map(({ folder, label, depth }) => [folder.id, label, depth]), [
    ['root', 'Work', 0], ['child', 'Team', 1], ['leaf', 'Secrets', 2],
  ]);
  assert.deepEqual(flattenFolderTree(tree, new Set(['child'])).map(({ folder }) => folder.id), ['root', 'child']);
});

test('missing parents and duplicate names do not discard folders', () => {
  const folders = [folder('a', 'Work'), folder('b', 'Work'), folder('c', 'Missing/Child')];
  const rows = flattenFolderTree(buildFolderTree(folders), new Set());
  assert.deepEqual(rows.map(({ folder }) => folder.id), ['a', 'b', 'c']);
  assert.equal(rows[2].label, 'Missing/Child');
  assert.deepEqual(folders.map(({ decName }) => decName), ['Work', 'Work', 'Missing/Child']);
});
