// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Figures a switch did not report. The server used to send 0 for them, which the page printed as readings: "0%" CPU,
 * "0.0 W of 0 W budget". It sends null now: that is "-", without a bar, and a total counts only the switches that
 * answered and says how many did.
 */
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { downloadCsv } from '@/lib/csv';
import { renderWithProviders } from '@/test-utils';
import SwitchesPage from '../SwitchesPage';
import { apiPort, fakeSwitchApi, SWITCH } from './fakeSwitchApi';

vi.mock('@/lib/csv', async () => ({ ...(await vi.importActual<typeof import('@/lib/csv')>('@/lib/csv')), downloadCsv: vi.fn() }));

const oldAdapter = api.defaults.adapter;
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  api.defaults.adapter = oldAdapter;
});

const UNREAD = { uptime: null, cpu_usage: null, memory_usage: null, poe_budget: null, poe_used: null };
const cardOf = (title: string) => screen.getByText(title).closest('[data-slot="card"]') as HTMLElement;
const bars = (el: HTMLElement) => el.querySelectorAll('[role="progressbar"]').length;

function openList(items: unknown[]) {
  fakeSwitchApi({ '/switches': { data: { items, total: items.length } } });
  return renderWithProviders(<SwitchesPage />, { initialPath: '/switches', routePath: '/switches' });
}
async function openSwitch(over: Record<string, unknown>) {
  fakeSwitchApi({
    '/switches': { data: { items: [{ ...SWITCH, ...over }], total: 1 } },
    '/switches/sw-1/ports': { data: [apiPort(1)] },
  });
  renderWithProviders(<SwitchesPage />, { initialPath: '/switches/sw-1/overview', routePath: '/switches/:deviceId/:tab' });
  await screen.findByText('PoE power analysis');
}

describe('figures a switch did not report', { timeout: 20_000 }, () => {
  it('are a dash without a bar on the cards of the switch', async () => {
    await openSwitch(UNREAD);
    for (const title of ['PoE power', 'CPU', 'Memory', 'Uptime', 'PoE power analysis']) {
      const card = cardOf(title);
      expect(within(card).getByText('-'), title).toBeInTheDocument();
      expect(bars(card), title).toBe(0);
      expect(card, title).not.toHaveTextContent(/\d\s*W|\bW\b|\d%|null/);
    }
  });

  it('give no share of the budget when only the use or only the budget is known', async () => {
    await openSwitch({ poe_used: 12, poe_budget: null });
    for (const title of ['PoE power', 'PoE power analysis']) {
      expect(cardOf(title)).toHaveTextContent('12.0 W');
      expect(cardOf(title)).not.toHaveTextContent(/budget \(|of\s+W|null|0%/);
      expect(bars(cardOf(title)), title).toBe(0);
    }
    cleanup();
    await openSwitch({ poe_used: null, poe_budget: 250 });
    for (const title of ['PoE power', 'PoE power analysis']) {
      expect(cardOf(title)).toHaveTextContent('of 250 W budget');
      expect(cardOf(title)).not.toHaveTextContent(/0\.0|%/);
      expect(bars(cardOf(title)), title).toBe(0);
    }
  });

  it('keep a reported 0 as a 0', async () => {
    await openSwitch({ cpu_usage: 0, poe_used: 0, poe_budget: 250 });
    expect(cardOf('CPU')).toHaveTextContent('0%');
    expect(bars(cardOf('CPU'))).toBe(1);
    expect(cardOf('PoE power')).toHaveTextContent('0.0 W');
    expect(cardOf('PoE power analysis')).toHaveTextContent('of 250 W budget (0%)');
  });

  it('are a dash in the row of the list', async () => {
    openList([{ ...SWITCH, ...UNREAD }]);
    await userEvent.setup().click(await screen.findByRole('button', { name: /^Details of/ }));
    for (const label of ['Uptime', 'CPU', 'Memory']) {
      expect((await screen.findByText(label)).parentElement).toHaveTextContent(new RegExp(`^${label}-$`));
    }
    expect(screen.getByText('PoE').parentElement).toHaveTextContent(/^PoE-$/);
  });

  it('are left out of the total, which says how many switches answered', async () => {
    openList([{ ...SWITCH }, { ...SWITCH, id: 'sw-2', name: 'Annex', ...UNREAD }]);
    const card = (await screen.findByText('PoE power')).closest('[data-slot="card"]') as HTMLElement;
    expect(card).toHaveTextContent('10.0 W');
    expect(card).toHaveTextContent('of 250 W budget');
    expect(card).toHaveTextContent('1 of 2 PoE switches read');
  });

  it('do not count a switch without PoE ports as one that did not answer', async () => {
    openList([{ ...SWITCH }, { ...SWITCH, id: 'sw-2', name: 'Annex', ...UNREAD, poe_ports: 0 }]);
    const card = (await screen.findByText('PoE power')).closest('[data-slot="card"]') as HTMLElement;
    expect(card).toHaveTextContent('10.0 W');
    expect(card).not.toHaveTextContent('switches read');
  });

  it('give no total when no switch answered', async () => {
    openList([{ ...SWITCH, ...UNREAD }]);
    const card = (await screen.findByText('PoE power')).closest('[data-slot="card"]') as HTMLElement;
    expect(within(card).getByText('-')).toBeInTheDocument();
    expect(card).not.toHaveTextContent(/\d\s*W/);
    expect(card).toHaveTextContent('0 of 1 PoE switch read');
  });

  it('leave their cells in the export empty', async () => {
    openList([{ ...SWITCH, ...UNREAD }]);
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Export' }));
    const [head, row] = vi.mocked(downloadCsv).mock.calls[0][1].split('\n').map((l) => l.split(','));
    for (const col of ['poe_used', 'poe_budget']) expect(row[head.indexOf(col)], col).toBe('');
  });
});
