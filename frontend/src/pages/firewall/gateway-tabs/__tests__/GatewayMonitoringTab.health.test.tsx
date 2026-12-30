import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import i18n from 'i18next';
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

describe('gateway health card', () => {
  beforeEach(() => {
    for (const fn of Object.values(api)) fn.mockReset().mockImplementation(never);
  });

  it('reads OPNsense gateway items with their text measurements', async () => {
    api.getHealthCheck.mockResolvedValue({
      data: {
        healthy: true,
        health: {
          reachable: true,
          hostname: 'fw1.example.test',
          uptime: '3 days, 01:02:03',
          gateways: { status: 'ok', items: [{ name: 'WAN_DHCP', address: '192.0.2.1', status: 'online', status_translated: 'Online', loss: '0.0 %', delay: '9.4 ms' }] },
        },
      },
    });
    show();
    expect(await screen.findByText('fw1.example.test')).toBeInTheDocument();
    expect(screen.getByText('3d 1h')).toBeInTheDocument();
    // A known state reads in the UI's language, not OPNsense's own English status_translated.
    expect(screen.getByText('GatewayOverviewTab.wanHealth.states.online')).toBeInTheDocument();
    expect(screen.queryByText('Online')).not.toBeInTheDocument();
    expect(screen.getByText('9.4 ms')).toBeInTheDocument();
    expect(screen.getByText('0.0%')).toBeInTheDocument();
  });

  it("writes OPNsense's text measurements in the reader's number format, as the Overview tab does", async () => {
    // react-i18next is a double here, so the language is set on the instance the number format reads.
    const before = i18n.resolvedLanguage;
    i18n.resolvedLanguage = 'es';
    try {
      api.getHealthCheck.mockResolvedValue({ data: { healthy: true, health: { reachable: true, gateways: { status: 'ok', items: [
        { name: 'WAN_DHCP', status: 'online', loss: '0.4 %', delay: '9.4 ms' }, { name: 'LTE', status: 'online', delay: 'pending' },
      ] } } } });
      show();
      expect(await screen.findByText('9,4 ms')).toBeInTheDocument();
      expect(screen.getByText('0,4%')).toBeInTheDocument();
      // Anything that is not a plain figure stays as the gateway sent it.
      expect(screen.getByText('pending')).toBeInTheDocument();
    } finally {
      i18n.resolvedLanguage = before;
    }
  });

  it('reads the pfSense adapter rows: numbers in named fields and the monitor IP', async () => {
    api.getHealthCheck.mockResolvedValue({
      data: {
        healthy: true,
        health: {
          reachable: true,
          hostname: 'pf1.example.test',
          uptime: '00 Hour 06 Minutes 40 Seconds',
          gateways: [{ name: 'WAN_DHCP', interface: 'wan', address: '198.51.100.1', monitor_ip: '198.51.100.9', status: 'online', status_text: 'online', default_gateway: true, loss_pct: 0, delay_ms: 16.2, stddev_ms: 2.1 }],
        },
      },
    });
    show();
    expect(await screen.findByText('WAN_DHCP')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.9')).toBeInTheDocument();
    expect(screen.getByText('16.2 ms')).toBeInTheDocument();
    expect(screen.getByText('0.0%')).toBeInTheDocument();
    expect(screen.getByText('2.1 ms')).toBeInTheDocument();
    expect(screen.getByText('GatewayOverviewTab.wanHealth.default')).toBeInTheDocument();
  });

  it('names a pfSense state through the locale and labels the fields', async () => {
    api.getHealthCheck.mockResolvedValue({
      data: {
        healthy: true,
        health: {
          reachable: true,
          hostname: 'pf1.example.test',
          gateways: [{ name: 'WAN_LTE', status: 'loss', status_text: 'online (loss)', loss_pct: 12 }],
        },
      },
    });
    show();
    expect(await screen.findByText('GatewayOverviewTab.wanHealth.states.loss')).toBeInTheDocument();
    expect(screen.queryByText('online (loss)')).not.toBeInTheDocument();
    expect(screen.getByText('GatewayMonitoringTab.healthCheck.fields.hostname')).toBeInTheDocument();
  });
});
