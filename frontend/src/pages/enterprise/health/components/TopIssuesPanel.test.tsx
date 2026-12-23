// SPDX-License-Identifier: AGPL-3.0-only
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { enterpriseApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { TopIssuesPanel } from './TopIssuesPanel';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, enterpriseApi: { ...actual.enterpriseApi, getTopIssues: vi.fn() } };
});

describe('top issue component observations', () => {
  it.each([
    [null, null, 'N/A', null],
    ['latency', 0, 'Latency: 0', 'text-destructive'],
    ['reachability', 100, 'Reachability: 100', 'text-success'],
  ])('renders component %s with score %s truthfully', async (name, score, label, color) => {
    vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({ data: { issues: [{
      device_id: 'owned-device', device_name: 'Measured device', device_type: 'gateway',
      site_name: 'Main Site', site_id: 'owned-site', health_score: 0, health_status: 'critical',
      worst_component: name, worst_component_score: score,
    }] } } as Awaited<ReturnType<typeof enterpriseApi.getTopIssues>>);
    renderWithProviders(<TopIssuesPanel />);
    const badge = await screen.findByText(label as string);
    if (color) expect(badge).toHaveClass(color as string);
    else {
      expect(badge).not.toHaveClass('text-success');
      expect(badge).not.toHaveClass('text-destructive');
    }
    expect(screen.getByText('0', { exact: true })).toHaveClass('text-destructive');
  });

  it('leaves out healthy devices: the server lists the ten lowest scores whatever they are', async () => {
    const issue = (device_name: string, health_score: number) => ({
      device_id: device_name, device_name, device_type: 'switch', site_name: 'Main Site', site_id: 's', health_score,
      health_status: 'healthy', worst_component: 'reachability', worst_component_score: health_score,
    });
    vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({ data: { issues: [issue('Fine', 100)] } } as never);
    const { unmount } = renderWithProviders(<TopIssuesPanel />);
    expect(await screen.findByText('No health issues detected.')).toBeInTheDocument();
    unmount();
    vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({ data: { issues: [issue('Down', 0), issue('Fine', 90)] } } as never);
    renderWithProviders(<TopIssuesPanel />);
    expect(await screen.findByText('Down')).toBeInTheDocument();
    expect(screen.queryByText('Fine')).not.toBeInTheDocument();
  });
});
