import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({
  getTemperature: vi.fn(),
  getDiskUsage: vi.fn(),
  getTrafficStats: vi.fn(),
  getPFInfo: vi.fn(),
  getTelegrafStatus: vi.fn(),
  getMonitStatus: vi.fn(),
  getNetFlowStatus: vi.fn(),
  getHealthCheck: vi.fn(),
}));
vi.mock('@/lib/api', () => ({ gatewayApi: api }));
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

import { GatewayMonitoringTab } from '../GatewayMonitoringTab';

const never = () => new Promise(() => {});
function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <GatewayMonitoringTab gatewayId="gw-1" isActive />
    </QueryClientProvider>,
  );
}

describe('gateway monitoring stat cards', () => {
  beforeEach(() => {
    for (const fn of Object.values(api)) fn.mockReset().mockImplementation(never);
  });

  it('shows the cards whose answers carry numbers, zero included', async () => {
    api.getTemperature.mockResolvedValue({ data: { temperature: { current: 48 } } });
    api.getDiskUsage.mockResolvedValue({ data: { disk_usage: { used_percent: 0 } } });
    api.getPFInfo.mockResolvedValue({ data: { pf_info: { states: 0, limit: 400000 } } });
    show();
    expect(await screen.findByText('48 °C')).toBeInTheDocument();
    expect(await screen.findByText('0%')).toBeInTheDocument();
    expect(await screen.findByText('GatewayMonitoringTab.stats.pfStates')).toBeInTheDocument();
  });

  it('leaves out cards whose answers are in another shape', async () => {
    api.getTemperature.mockResolvedValue({ data: { temperature: [{ device: 'hw.acpi.thermal.tz0', temperature: '27.9' }] } });
    api.getDiskUsage.mockResolvedValue({ data: { disk_usage: { devices: [{ mountpoint: '/', used_pct: 12 }] } } });
    api.getPFInfo.mockResolvedValue({ data: { pf_info: { info: 'Status: Enabled' } } });
    api.getHealthCheck.mockResolvedValue({ data: { healthy: true } });
    show();
    expect(await screen.findByText('GatewayMonitoringTab.stats.healthy')).toBeInTheDocument();
    expect(screen.queryByText('GatewayMonitoringTab.stats.temperature')).not.toBeInTheDocument();
    expect(screen.queryByText('GatewayMonitoringTab.stats.diskUsage')).not.toBeInTheDocument();
    expect(screen.queryByText('GatewayMonitoringTab.stats.pfStates')).not.toBeInTheDocument();
    expect(screen.queryByText('- °C')).not.toBeInTheDocument();
  });
});
