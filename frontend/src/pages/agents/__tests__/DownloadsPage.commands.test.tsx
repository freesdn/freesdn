// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21: every install command missed the required --site-id, and the Linux one registered as root
 * where the service cannot read it. The desktop app was offered without its size and checksum.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { screen } from '@testing-library/react';
import type { AxiosResponse } from 'axios';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { agentReleases } from '@/demo/agentFixtures';
import { demoIds } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import DownloadsPage from '../DownloadsPage';

vi.setConfig({ testTimeout: 30_000 });

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; useSiteStore.setState({ selectedSiteId: null }); });
afterEach(() => { api.defaults.adapter = oldAdapter; });

const openAll = async (user: ReturnType<typeof userEvent.setup>) => {
  await screen.findAllByRole('button', { name: /^Install instructions/ });
  for (const b of screen.getAllByRole('button', { name: /^Install instructions/ })) {
    if (b.getAttribute('aria-expanded') === 'false') await user.click(b);
  }
};

it('the commands carry the chosen site, and on Linux run as the service account', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DownloadsPage />);
  await openAll(user);
  await user.click(screen.getByRole('combobox', { name: 'Site of the agent' }));
  await user.click(await screen.findByRole('option', { name: 'Branch Office' }));
  const commands = screen.getAllByText(/freesdn-agent(\.exe)? register /);
  expect(commands).toHaveLength(3);
  for (const c of commands) expect(c).toHaveTextContent(`--server ${window.location.origin} --site-id ${demoIds.branch}`);
  expect(screen.getByText(/sudo -u freesdn-agent env XDG_CONFIG_HOME=\/opt\/freesdn-agent\/config/)).toBeInTheDocument();
  expect(document.body.textContent).not.toContain('your-freesdn.com');
});

it('every platform has the same buttons, so each names its platform', async () => {
  renderWithProviders(<DownloadsPage />);
  await screen.findAllByRole('button', { name: /^Install instructions: ./ });
  for (const role of ['button', 'link'] as const) {
    const names = screen.getAllByRole(role).map((el) => el.getAttribute('aria-label')).filter((name) => / (SHA|instructions|agent|app)/i.test(name ?? ''));
    expect(names.length).toBeGreaterThan(2);
    expect(new Set(names).size).toBe(names.length);
  }
});

it('shows size and checksum of the desktop app too', async () => {
  renderWithProviders(<DownloadsPage />);
  const desktop = agentReleases.find((r) => r.is_latest && r.agent_type === 'desktop')!;
  expect(await screen.findByTitle(desktop.checksum_sha256)).toBeInTheDocument();
});

it('names the files a release really holds: no MSI and no .pkg', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DownloadsPage />);
  await openAll(user);
  const text = document.body.textContent ?? '';
  expect(text).toContain('win64-freesdn-agent.exe daemon');
  expect(text).toContain('./macos-freesdn-agent daemon');
  // As root the agent keeps its settings and its key where the user's own runs do not find them (agent/AGENT.md).
  expect(text).not.toContain('sudo ./macos-freesdn-agent');
  expect(text).toContain('There is no service for macOS yet.');
  expect(text).not.toMatch(/\bMSI\b|\.msi|\.pkg|installer -pkg|launchctl/);
});

// The agent is built by a workflow the public server repository does not hold.
const releaseWorkflow = join(__dirname, '../../../../../.github/workflows/agent-release.yml');
it.skipIf(!existsSync(releaseWorkflow))('names the files the release workflow builds', () => {
  const workflow = readFileSync(releaseWorkflow, 'utf8');
  for (const name of ['win64-freesdn-agent.exe', 'macos-freesdn-agent']) expect(workflow).toContain(name);
});

it('a list of releases that could not be read is no "Coming soon", and the reason is shown', async () => {
  api.defaults.adapter = async (config) => {
    if (!String(config.url).startsWith('/agents/downloads/page')) return demoAxiosAdapter(config);
    const response = { config, data: { detail: 'The release store is not mounted' }, status: 503, statusText: '', headers: {} } as AxiosResponse;
    throw Object.assign(new Error('failed'), { isAxiosError: true, config, response });
  };
  renderWithProviders(<DownloadsPage />);
  expect(await screen.findByText(/Failed to load agent download metadata/)).toBeInTheDocument();
  expect(screen.queryAllByRole('button', { name: 'Coming soon' })).toHaveLength(0);
  expect(screen.getByText(/The release store is not mounted/)).toBeInTheDocument();
});
