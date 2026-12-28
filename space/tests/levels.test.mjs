import {test} from 'node:test';
import assert from 'node:assert/strict';
import {explain, label, parseLevel, ZONES} from '../levels.mjs';
test('zones follow firewalld from trusted to drop', () => {
  assert.equal(ZONES.length, 10);
  assert.equal(parseLevel('public'), 7); assert.equal(parseLevel('9'), 9);
  assert.throws(() => parseLevel('10'));
});
test('home and system files are level 0 and protected', () => {
  assert.equal(label('~/.bashrc').level, 0);
  assert.equal(explain('public', 'write', '~/.bashrc').allowed, false);
  assert.equal(explain('public', 'read', '~/.ssh/id_ed25519').allowed, false);
  assert.equal(explain('trusted', 'write', '/etc/passwd').allowed, false);
  assert.equal(explain('public', 'read', '/etc/hosts').allowed, true);
});
test('downloads are level 9 and only run at level 9', () => {
  assert.equal(label('~/Downloads/setup.sh').level, 9);
  assert.equal(explain('home', 'run', '~/Downloads/setup.sh').allowed, false);
  assert.equal(explain('drop', 'run', '~/Downloads/setup.sh').allowed, true);
  assert.equal(explain('drop', 'write', '/tmp/x').allowed, false);
});
test('extra rules lower a folder and the nearest rule wins', () => {
  const rules = '~/Projects 3\n~/Projects/vendor 6';
  assert.equal(explain('home', 'write', '~/Projects/app/main.rs', rules).allowed, true);
  assert.equal(explain('work', 'write', '~/Projects/app/main.rs', rules).allowed, false);
  assert.equal(explain('external', 'write', '~/Projects/vendor/lib', rules).allowed, true);
  assert.equal(explain('home', 'run', '~/Projects/vendor/tool', rules).allowed, false);
});
