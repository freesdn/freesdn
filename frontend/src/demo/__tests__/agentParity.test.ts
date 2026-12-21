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
// agent/pyproject.toml or agent/CHANGELOG.md. These two checks run in the monorepo only.
const noAgentTree = !existsSync(resolve(process.cwd(), '../agent/pyproject.toml'));

describe('demo agent releases', () => {
  it.skipIf(noAgentTree)('latest is the agent package version', () => {
    const pkg = read('../agent/pyproject.toml').match(/^version = "([^"]+)"/m)?.[1];
    expect(AGENT_LATEST).toBe(pkg);
    for (const r of agentReleases.filter((x) => x.is_latest)) expect(r.version).toBe(AGENT_LATEST);
  });

  it.skipIf(noAgentTree)('every listed version is a released one (agent/CHANGELOG.md)', () => {
    const released = new Set([...read('../agent/CHANGELOG.md').matchAll(/^## \[(\d+\.\d+\.\d+)\]/gm)].map((m) => m[1]));
    for (const r of agentReleases) expect(released.has(r.version), r.version).toBe(true);
  });

  it('platforms and install commands match agent_downloads.py', () => {
    const src = read('../backend/app/api/v1/endpoints/agent_downloads.py');
    const page = downloadsPage('0.0.0');
    for (const p of page.platforms ?? []) {
      expect(src, p.platform).toContain(`"${p.platform}": {`);
      for (const cmd of p.install_commands ?? []) expect(src, cmd).toContain(cmd);
    }
  });
});
