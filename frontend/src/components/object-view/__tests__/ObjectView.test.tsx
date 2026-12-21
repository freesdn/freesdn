// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A controller reply FreeSDN does not model reads as a list (keys as the device names them), not a JSON dump; the
 * raw reply stays behind a disclosure.
 */
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ObjectView } from '../ObjectView';
import { formatDateTime } from '@/lib/formatLocale';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) => (opts ? `${key}(${Object.values(opts).join(',')})` : key),
  }),
}));

describe('ObjectView', () => {
  it('names a key the page knows and keeps the device key as its tooltip; other keys stay raw', () => {
    render(
      <ObjectView
        value={[{ connection: 'con1', remote_host: '203.0.113.10', vendor_extra: 'x' }]}
        labels={{ connection: 'Connection', remote_host: 'Remote address' }}
      />,
    );
    const headers = screen.getAllByRole('columnheader').map((h) => h.textContent);
    expect(headers).toEqual(['Connection', 'Remote address', 'vendor_extra']);
    expect(screen.getByText('Remote address')).toHaveAttribute('title', 'remote_host');
    expect(screen.getByText('vendor_extra')).toHaveClass('font-mono');
  });

  it('lists scalars, booleans, lists, nested groups and records', () => {
    const { container } = render(<ObjectView value={{
      enable: true,
      mode: 'auto',
      dns: ['192.0.2.53', '198.51.100.53'],
      lease: null,
      wan: { name: 'WAN1', up: false },
      ports: [{ port: 1, speed: 1000 }, { port: 2, speed: 100 }],
    }} />);
    const top = container.querySelector('dl')!;
    const row = (key: string) => [...top.children].find((c) => c.querySelector('dt')?.textContent === key)!.querySelector('dd')!;
    expect(row('enable')).toHaveTextContent('yes');
    expect(row('mode')).toHaveTextContent('auto');
    expect(row('dns')).toHaveTextContent('192.0.2.53, 198.51.100.53');
    expect(row('lease')).toHaveTextContent('-');
    expect(within(row('wan')).getByText('WAN1')).toBeInTheDocument();
    expect(within(row('wan')).getByText('no')).toBeInTheDocument();
    expect(within(row('ports')).getAllByRole('row')).toHaveLength(3);
    expect(screen.getByText('objectView.raw')).toBeInTheDocument();
  });

  it('shows a time that names its zone as a date, and other text as sent', () => {
    render(<ObjectView value={{ last_check: '2026-12-07T03:59:12+00:00', uptime: '18 days 04:12:38' }} />);
    expect(screen.getByText(formatDateTime(new Date('2026-12-07T03:59:12Z')))).toBeInTheDocument();
    expect(screen.getByText('18 days 04:12:38')).toBeInTheDocument();
  });

  it('says nothing was returned for an empty reply', () => {
    render(<ObjectView value={{}} />);
    expect(screen.getByText('objectView.empty')).toBeInTheDocument();
    expect(screen.queryByText('objectView.raw')).not.toBeInTheDocument();
  });
});
