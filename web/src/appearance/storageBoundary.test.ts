import { expect, it } from 'vitest';
import { STORAGE_KEYS } from './preferences';

const appSources = import.meta.glob<string>(
  ['../**/*.{ts,tsx}', '!../**/*.test.*', '!../**/__tests__/**'],
  { query: '?raw', import: 'default', eager: true },
);

const publicScripts = import.meta.glob<string>(
  ['../../public/**/*.js'],
  { query: '?raw', import: 'default', eager: true },
);

function stripJsComments(source: string): string {
  let out = '';
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < source.length) {
        const cur = source[i];
        out += cur;
        i += 1;
        if (cur === '\\' && i < source.length) {
          out += source[i];
          i += 1;
        } else if (cur === quote) {
          break;
        }
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

it('allows only approved browser preference keys', () => {
  expect(Object.values(STORAGE_KEYS).sort()).toEqual([
    'parins-background',
    'parins-background-overlay',
    'parins-language',
    'parins-log-refresh',
    'parins-theme',
  ]);
});

it('confines browser storage and BroadcastChannel to their owning modules', () => {
  const allSources = { ...appSources, ...publicScripts };
  expect(Object.keys(appSources).length).toBeGreaterThan(30);

  const themeInitEntry = Object.entries(publicScripts).find(([path]) => path.endsWith('/theme-init.js'));
  expect(themeInitEntry).toBeDefined();

  const approvedKeys = new Set<string>(Object.values(STORAGE_KEYS));
  const localStorageOwners = new Set<string>();
  const indexedDbOwners = new Set<string>();
  const broadcastOwners = new Set<string>();

  for (const [path, raw] of Object.entries(allSources)) {
    const code = stripJsComments(raw);
    if (/\bsessionStorage\b/.test(code)) {
      throw new Error(`${path}: sessionStorage is forbidden; never persist credentials, session bindings, PEM, logs, or drafts in browser storage.`);
    }
    if (/\bdocument\.cookie\b/.test(code)) {
      throw new Error(`${path}: document.cookie access is forbidden; management sessions must stay HttpOnly cookies paired with in-memory bindings.`);
    }
    if (/\blocalStorage\b/.test(code)) {
      localStorageOwners.add(path);
    }
    if (/\bindexedDB\b/.test(code)) {
      indexedDbOwners.add(path);
    }
    if (/\bBroadcastChannel\b/.test(code)) {
      broadcastOwners.add(path);
    }
  }

  expect([...localStorageOwners].sort()).toEqual([
    '../../public/theme-init.js',
    './preferences.ts',
  ]);
  expect([...indexedDbOwners]).toEqual(['./imageStore.ts']);
  expect([...broadcastOwners]).toEqual(['../session/context.tsx']);

  const themeInitCode = stripJsComments(themeInitEntry![1]);
  const themeInitKeys = [...themeInitCode.matchAll(/\blocalStorage\.getItem\(\s*(['"])([^'"]+)\1\s*\)/g)]
    .map((match) => match[2]);
  expect(themeInitKeys.length).toBeGreaterThan(0);
  for (const key of themeInitKeys) {
    expect(approvedKeys.has(key), `theme-init.js read unapproved localStorage key: ${key}`).toBe(true);
  }

  const sessionContextCode = stripJsComments(appSources['../session/context.tsx']);
  const posted = [...sessionContextCode.matchAll(/\.postMessage\(\s*([^)]*?)\s*\)/g)]
    .map((match) => match[1].trim());
  expect(posted).toEqual(["'changed'"]);
});
