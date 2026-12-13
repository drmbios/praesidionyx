// The LPS file-level model, mirrored from crates/lps-levels for the browser.
// It explains decisions; Landlock and seccomp enforce them on Linux.
export const HOME = '/home/you';
export const ZONES = [
  {level:0,name:'core',firewalld:'—',network:'Not a sandbox: LPS and the system itself.'},
  {level:1,name:'trusted',firewalld:'trusted',network:'No limits.'},
  {level:2,name:'internal',firewalld:'internal',network:'Any TCP; no raw or packet sockets.'},
  {level:3,name:'home',firewalld:'home',network:'Any TCP; no raw or packet sockets.'},
  {level:4,name:'work',firewalld:'work',network:'Outgoing TCP only; cannot listen.'},
  {level:5,name:'dmz',firewalld:'dmz',network:'Outgoing TCP to 22, 25, 53, 80, 443, 465, 587, 853, 993.'},
  {level:6,name:'external',firewalld:'external',network:'Outgoing TCP to 53, 80, 443, 853.'},
  {level:7,name:'public',firewalld:'public',network:'Outgoing TCP to 53, 443, 853.'},
  {level:8,name:'block',firewalld:'block',network:'No network.'},
  {level:9,name:'drop',firewalld:'drop',network:'No network; no signals or abstract sockets outside itself.'},
];
export const DEFAULTS = `
/ 0 system
/boot 0 system
/etc 0 system
/usr 0 system
/opt 0 system
/srv 0 system
/var 0 system
/var/lib 0 private
/run 0 system
/proc 0 system
/sys 0 system
/dev 0 system
/root 0 private
/home 0 private
/run/user 0 private
/media 3 data
/mnt 3 data
/tmp 8 data
/var/tmp 8 data
/dev/shm 8 data
/dev/tty 8 data
/dev/pts 8 data
/dev/ptmx 8 data
/dev/null 9 data
/dev/zero 9 data
/dev/full 9 data
/dev/random 9 data
/dev/urandom 9 data
~/Downloads 9 data`;
const KINDS = ['system','private','data'];
export function parseLevel(text) {
  const t = String(text).trim().toLowerCase();
  if (/^[0-9]$/.test(t)) return Number(t);
  const zone = ZONES.find(z => z.name === t);
  if (zone) return zone.level;
  throw new Error(`"${text}" is not a level (0 to 9) or a zone name.`);
}
export function normalize(path) {
  let p = String(path).trim();
  if (p === '~' || p.startsWith('~/')) p = HOME + p.slice(1);
  if (!p.startsWith('/')) throw new Error('Use a full path that starts with / or ~.');
  const parts = [];
  for (const part of p.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') parts.pop(); else parts.push(part);
  }
  return '/' + parts.join('/');
}
export function parseRules(text) {
  const rules = new Map();
  for (const raw of text.split('\n')) {
    const line = raw.replace(/#.*/, '').trim();
    if (!line) continue;
    const [path, level, kind = 'data'] = line.split(/\s+/);
    if (!KINDS.includes(kind)) throw new Error(`Unknown kind "${kind}" in: ${raw}`);
    rules.set(normalize(path), {level: parseLevel(level), kind});
  }
  return rules;
}
const inside = (path, folder) => folder === '/' || path === folder || path.startsWith(folder + '/');
export function label(path, rules = parseRules(DEFAULTS)) {
  const p = normalize(path);
  let best = null;
  for (const [folder, rule] of rules)
    if (inside(p, folder) && (!best || folder.length > best.folder.length)) best = {folder, ...rule};
  return {path: p, level: best.level, kind: best.kind, because: best.folder};
}
export function decide(subject, action, object) {
  const s = subject, o = object.level;
  if (s === 0) return {allowed: true, reason: 'Level 0 is not a sandbox: it is you and the system itself.'};
  const read = object.kind === 'private' && s > o
    ? {allowed: false, reason: `Private files at level ${o} can only be read by programs at level ${o} or more trusted (a lower number).`}
    : {allowed: true, reason: `Level ${s} programs may read ${object.kind} files at level ${o}.`};
  if (action === 'read') return read;
  if (action === 'write') {
    if (object.kind === 'system') return {allowed: false, reason: 'System files are never changed by confined programs.'};
    if (o < s) return {allowed: false, reason: `A level ${s} program may only change files at level ${s} to 9, and this file is more trusted.`};
    return {allowed: true, reason: `Level ${s} programs may change files at level ${s} to 9.`};
  }
  if (action === 'run') {
    if (!read.allowed) return read;
    if (o > s) return {allowed: false, reason: `A level ${s} program may only run files at level 0 to ${s}, so a less trusted file cannot borrow its rights.`};
    return {allowed: true, reason: `Level ${s} programs may run files at level 0 to ${s}.`};
  }
  throw new Error('Action must be read, write or run.');
}
export function explain(levelText, action, path, extraRules = '') {
  const level = parseLevel(levelText);
  const rules = parseRules(DEFAULTS + '\n' + extraRules);
  const object = label(path, rules);
  const zone = ZONES[level];
  return {level, zone: zone.name, object, ...decide(level, action, object)};
}
