import assert from 'node:assert/strict';
import test from 'node:test';

import { changelogMixin } from '../src/app/changelog.js';
import { CHANGELOG } from '../src/changelog.js';

const segments = (text) => changelogMixin.changelogSegments(text);

test('code spans come out as code segments', () => {
  assert.deepEqual(segments('`?url=` links open SBOMs.'), [
    { code: true, text: '?url=' },
    { code: false, text: ' links open SBOMs.' }
  ]);
  assert.deepEqual(segments('Graph shows `hasTestCase` edges'), [
    { code: false, text: 'Graph shows ' },
    { code: true, text: 'hasTestCase' },
    { code: false, text: ' edges' }
  ]);
});

test('text without backticks is one plain segment', () => {
  assert.deepEqual(segments('License compatibility analyzer.'), [
    { code: false, text: 'License compatibility analyzer.' }
  ]);
});

test('an unclosed backtick stays literal', () => {
  assert.deepEqual(segments('a `b` c `d'), [
    { code: false, text: 'a ' },
    { code: true, text: 'b' },
    { code: false, text: ' c `d' }
  ]);
  assert.deepEqual(segments('`d'), [{ code: false, text: '`d' }]);
});

test('every changelog entry closes its code spans', () => {
  for (const release of CHANGELOG) {
    for (const item of release.items) {
      const ticks = item.text.split('`').length - 1;
      assert.equal(ticks % 2, 0, `${release.version}: ${item.text}`);
    }
  }
});
