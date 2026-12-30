// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
//
// What Cloudflare Pages may answer for a missing script of the public demo.
//
// Pages has no file for /devices, and answers the start page with a 200 because the
// site has no 404.html at its top. It did the same for a script that was not there yet,
// seconds after a deploy, and the year of cache on that folder kept the start page under
// the script's name (26 December 2026). So the folder of the scripts has a 404.html of
// its own, nothing in it gets a long life, and it is not /assets/, where wrong answers
// may still be kept.

/** The folder `build:demo` puts scripts, styles and fonts in, from its command. */
export function scriptsFolder(buildCommand) {
  return /--assetsDir[ =]([^\s&]+)/.exec(buildCommand ?? '')?.[1] ?? 'assets';
}

/** The rules of a Cloudflare `_headers` file: a path, and indented headers under it. */
export function headerRules(text) {
  const rules = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    if (!/^\s/.test(line)) {
      rules.push({ path: line.trim(), headers: [] });
      continue;
    }
    const colon = line.indexOf(':');
    if (colon > 0 && rules.length) {
      rules.at(-1).headers.push([line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()]);
    }
  }
  return rules;
}

/** `*` stands for anything and `:name` for one part of the path; a host may come first. */
function matches(rulePath, path) {
  const pattern = rulePath
    .replace(/^https?:\/\/[^/]+/, '')
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/:[A-Za-z]\w*/g, '[^/]+');
  return new RegExp(`^${pattern}$`).test(path);
}

function livesOn([name, value]) {
  if (name === 'expires') return true;
  if (!name.endsWith('cache-control')) return false;
  return /immutable/i.test(value) || /(max-age|s-maxage)\s*=\s*"?0*[1-9]/i.test(value);
}

/**
 * Everything that could put a wrong answer under a script's name for good.
 *
 * @param {{ folder: string, headers: string, worker: string, has: (path: string) => boolean }} site
 * @returns {string[]}
 */
export function cacheProblems({ folder, headers, worker, has }) {
  const problems = [];
  if (folder === 'assets' || folder.startsWith('assets/')) {
    problems.push('the scripts are in /assets/, where Cloudflare may still keep wrong answers: build with --assetsDir demo-files');
  }
  const files = ['x.js', 'x.css', 'x.woff2'].map((file) => `/${folder}/${file}`);
  for (const rule of headerRules(headers)) {
    if (!files.some((file) => matches(rule.path, file))) continue;
    for (const header of rule.headers.filter(livesOn)) {
      problems.push(`_headers keeps a wrong answer: "${rule.path}" gives /${folder}/ "${header.join(': ')}"`);
    }
  }
  if (!has(`${folder}/404.html`)) {
    problems.push(`${folder}/404.html is missing: Pages answers the start page for a missing script`);
  }
  if (has('404.html')) {
    problems.push('404.html at the top: Pages answers it for /devices and every other page of the demo');
  }
  if (!worker.includes(`'/${folder}/'`)) {
    problems.push(`sw.js does not know /${folder}/, so every visit loads all scripts again`);
  }
  return problems;
}
