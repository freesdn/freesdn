import type React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { useGatewayNotSupported, useGatewayReadNotice, useGatewayReadPending, useGatewayTableEmpty } from '../useGatewayNotSupported';

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

function apiError(status: number, message: string) {
  return Object.assign(new Error(message), {
    isAxiosError: true,
    response: { status, data: { error: { code: 'DEVICE_ERROR', type: 'adapter_error', message } } },
  });
}

function Probe({ reads, only501 = false, table = false }: { reads: string[]; only501?: boolean; table?: boolean }) {
  const unsupported = useGatewayNotSupported();
  const failed = useGatewayReadNotice();
  const tableEmpty = useGatewayTableEmpty();
  if (table) return <div>{tableEmpty(...reads)}</div>;
  const notice = only501 ? unsupported : failed;
  return <div>{notice(...reads) ?? <p>none-configured</p>}</div>;
}

async function show(reads: string[], answers: Record<string, unknown>, only501 = false, table = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const fetchers: Record<string, ReturnType<typeof vi.fn<() => Promise<unknown>>>> = {};
  for (const [read, answer] of Object.entries(answers)) {
    fetchers[read] = vi.fn(() => (answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer)));
    await client.prefetchQuery({ queryKey: ['gateways', 'gw-1', read], queryFn: () => fetchers[read]() });
  }
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/firewall/gateways/gw-1']}>
        <Routes><Route path="/firewall/gateways/:id" element={<Probe reads={reads} only501={only501} table={table} />} /></Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return fetchers;
}

describe('gateway empty states', () => {
  it('say the gateway could not be read, without echoing the device reason, when the read failed', async () => {
    const fetchers = await show(['dyndns'], { dyndns: apiError(502, 'Connection refused by 10.30.0.1:443') });
    expect(screen.getByRole('alert')).toHaveTextContent('GatewayLiveRead.readFailed');
    expect(screen.queryByText(/Connection refused/)).not.toBeInTheDocument();
    expect(screen.queryByText('none-configured')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'GatewayLiveRead.retry' }));
    expect(fetchers.dyndns).toHaveBeenCalledTimes(2);
  });

  it('say not supported when every read answered 501', async () => {
    await show(['dyndns'], { dyndns: apiError(501, 'This gateway does not support this read') });
    expect(screen.getByText('GatewayLiveRead.notSupported')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('leave "none configured" to the caller when the read answered', async () => {
    await show(['dyndns'], { dyndns: { data: { dyndns: [] } } });
    expect(screen.getByText('none-configured')).toBeInTheDocument();
  });

  it('report a failure even when another read of the same card is unsupported', async () => {
    await show(['ipsec', 'ipsec-status'], { ipsec: apiError(504, 'The gateway did not answer in time'), 'ipsec-status': apiError(501, 'x') });
    expect(screen.getByRole('alert')).toHaveTextContent('GatewayLiveRead.readFailed');
  });

  it('leave a failed read to the card that has its own failure state (the 501-only notice)', async () => {
    await show(['backups'], { backups: apiError(502, 'x') }, true);
    expect(screen.getByText('none-configured')).toBeInTheDocument();
  });
});

describe('a gateway table with no rows', () => {
  it('says the gateway returned none once the read answered an empty list', async () => {
    await show(['nat-rules'], { 'nat-rules': { data: { rules: [] } } }, false, true);
    expect(screen.getByRole('status')).toHaveTextContent('GatewayLiveRead.none');
  });

  it('says the read failed, or is not supported, instead of none', async () => {
    await show(['arp'], { arp: apiError(502, 'x') }, false, true);
    expect(screen.getByRole('alert')).toHaveTextContent('GatewayLiveRead.readFailed');
    expect(screen.queryByText('GatewayLiveRead.none')).not.toBeInTheDocument();
  });

  it('says not supported where the read answered 501', async () => {
    await show(['ndp'], { ndp: apiError(501, 'x') }, false, true);
    expect(screen.getByText('GatewayLiveRead.notSupported')).toBeInTheDocument();
    expect(screen.queryByText('GatewayLiveRead.none')).not.toBeInTheDocument();
  });
});

describe('a gateway read still on its way', () => {
  function renderPending(node: React.ReactNode, answered: Record<string, unknown> = {}) {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    // Never answers: the read is fetching for the whole test.
    void client.prefetchQuery({ queryKey: ['gateways', 'gw-1', 'plugins'], queryFn: () => new Promise(() => {}) });
    for (const [read, answer] of Object.entries(answered)) client.setQueryData(['gateways', 'gw-1', read], answer);
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/firewall/gateways/gw-1']}>
          <Routes><Route path="/firewall/gateways/:id" element={node} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
  }
  function Pending({ reads }: { reads: string[] }) {
    const pending = useGatewayReadPending();
    return <p>{pending(...reads) ? 'pending' : 'answered'}</p>;
  }

  it('says it is reading, not "none", in a card and in a table', () => {
    renderPending(<><Probe reads={['plugins']} /><Probe reads={['plugins']} table /></>);
    expect(screen.getAllByRole('status').map((s) => s.textContent)).toEqual(['GatewayLiveRead.reading', 'GatewayLiveRead.reading']);
    expect(screen.queryByText('none-configured')).not.toBeInTheDocument();
    expect(screen.queryByText('GatewayLiveRead.none')).not.toBeInTheDocument();
  });

  it('tells a count whether any of its reads is still pending', () => {
    renderPending(<><Pending reads={['plugins']} /><Pending reads={['vips']} /></>, { vips: { data: { virtual_ips: [] } } });
    expect(screen.getAllByText(/pending|answered/).map((p) => p.textContent)).toEqual(['pending', 'answered']);
  });
});
