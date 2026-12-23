// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo must not offer an agent version that does not exist, and its
 * install instructions are the backend's own.
 */
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AGENT_LATEST, agentReleases, downloadsPage } from '../agentFixtures';

const read = (p: string) => readFileSync(resolve(process.cwd(), p), 'utf8').replace(/\r\n/g, '\n');
// agent/ ships as its own public repo (freesdn/freesdn-agent), so the public freesdn checkout has no
// agent/CHANGELOG.md. These two checks run in the monorepo only.
const noAgentTree = !existsSync(resolve(process.cwd(), '../agent/CHANGELOG.md'));

/** The agent's released versions, newest first. Only a dated heading is a release: "## [1.0.5] - Unreleased" is not. */
const releasedVersions = () =>
  [...read('../agent/CHANGELOG.md').matchAll(/^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}\s*$/gm)].map((m) => m[1]);

/**
 * One platform's `install_commands` in agent_downloads.py, as Python reads them: a long command is written as several
 * strings one after another, and a backslash is written twice.
 */
const serverCommands = (src: string, platform: string): string[] => {
  const block = src.split(`"${platform}": {`)[1]?.match(/"install_commands": \[([\s\S]*?)\n\s*\],/)?.[1] ?? '';
  const commands: string[] = [];
  let open = false;
  for (const [token] of block.matchAll(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|,/g)) {
    if (token === ',') { open = false; continue; }
    const text = token.slice(1, -1).replace(/\\(.)/g, '$1');
    if (open) commands[commands.length - 1] += text;
    else commands.push(text);
    open = true;
  }
  return commands;
};

describe('demo agent releases', () => {
  // Not the version in agent/pyproject.toml: that one goes up before its release day.
  it.skipIf(noAgentTree)('latest is the newest released agent version', () => {
    expect(AGENT_LATEST).toBe(releasedVersions()[0]);
    for (const r of agentReleases.filter((x) => x.is_latest)) expect(r.version).toBe(AGENT_LATEST);
  });

  it.skipIf(noAgentTree)('every listed version is a released one (agent/CHANGELOG.md)', () => {
    const released = new Set(releasedVersions());
    for (const r of agentReleases) expect(released.has(r.version), r.version).toBe(true);
  });

  it('platforms and install commands match agent_downloads.py', () => {
    const src = read('../backend/app/api/v1/endpoints/agent_downloads.py');
    const page = downloadsPage('0.0.0');
    for (const p of page.platforms ?? []) {
      expect(src, p.platform).toContain(`"${p.platform}": {`);
      expect(p.install_commands, p.platform).toEqual(serverCommands(src, p.platform));
    }
  });
});
