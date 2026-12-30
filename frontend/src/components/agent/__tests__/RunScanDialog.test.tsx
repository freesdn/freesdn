// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, it, expect, vi, beforeEach, type Mock } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils/render';
import { useAuthStore } from '@/stores/authStore';
import { signInAs } from '@/pages/voip/__tests__/viewOnly';
import { RunScanDialog } from '../RunScanDialog';

vi.mock('@/lib/api/agents', () => ({
  agentsApi: {
    runScan: vi.fn(),
    getScanStatus: vi.fn(),
  },
}));

import { agentsApi } from '@/lib/api/agents';

const AGENT_ID = 'agent-uuid-1';
const TASK_ID = 'task-uuid-1';

function baseTask(overrides: Record<string, unknown> = {}) {
  return {
    id: TASK_ID,
    agent_id: AGENT_ID,
    task_type: 'scan_network',
    task_data: { scan_type: 'quick' },
    priority: 3,
    status: 'running',
    progress: 0,
    result: null,
    error_message: null,
    scheduled_at: null,
    started_at: new Date().toISOString(),
    completed_at: null,
    max_retries: 3,
    retry_count: 0,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  };
}

describe('RunScanDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('names every scan an agent can report in words, not by its code', async () => {
    const user = userEvent.setup();
    renderWithProviders(
      <RunScanDialog agentId={AGENT_ID} agentName="laptop_agent" agentStatus="online"
        supportedScanTypes={['quick', 'camera', 'voip', 'iot', 'port', 'windows', 'full']} />,
    );
    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    await user.click(await screen.findByRole('combobox', { name: 'Scan type' }));
    expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual([
      'Quick', 'Camera (ONVIF + SADP)', 'VoIP (SIP + mDNS)', 'IoT (mDNS + SSDP)', 'Port scan', 'Windows (NetBIOS + SMB)', 'Full',
    ]);
  });

  it('renders disabled trigger when agent is offline', () => {
    renderWithProviders(
      <RunScanDialog
        agentId={AGENT_ID}
        agentName="laptop_agent"
        agentStatus="offline"
        supportedScanTypes={['quick', 'full']}
      />,
    );
    const trigger = screen.getByRole('button', { name: /Run scan now/i });
    expect(trigger).toBeDisabled();
  });

  it('opens the dialog and shows scan_type options from capabilities', async () => {
    const user = userEvent.setup();
    renderWithProviders(
      <RunScanDialog
        agentId={AGENT_ID}
        agentName="laptop_agent"
        agentStatus="online"
        supportedScanTypes={['quick', 'full', 'voip']}
      />,
    );

    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    expect(
      await screen.findByText(/Run scan on laptop_agent/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Filtered by this agent's advertised capabilities/i),
    ).toBeInTheDocument();
  });

  it('takes a time limit of at most 1800 s, where the agent ends every scan', async () => {
    const user = userEvent.setup();
    renderWithProviders(
      <RunScanDialog agentId={AGENT_ID} agentName="laptop_agent" agentStatus="online" supportedScanTypes={['quick']} />,
    );
    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    const limit = await screen.findByLabelText(/Timeout/i);
    await user.clear(limit);
    await user.type(limit, '1801');
    expect(limit).toHaveAttribute('aria-invalid', 'true');
    await user.clear(limit);
    await user.type(limit, '1800');
    expect(limit).not.toHaveAttribute('aria-invalid', 'true');
    await user.click(screen.getByRole('button', { name: /Start scan/i }));
    await waitFor(() => expect(agentsApi.runScan).toHaveBeenCalledWith(AGENT_ID, expect.objectContaining({ timeout_seconds: 1800 })));
  });

  it.each([['full', true], ['quick', false]])('says how long a scan can take: %s %s', async (type, said) => {
    const user = userEvent.setup();
    renderWithProviders(
      <RunScanDialog agentId={AGENT_ID} agentName="laptop_agent" agentStatus="online" supportedScanTypes={[type]} />,
    );
    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    await screen.findByLabelText(/Timeout/i);
    expect(screen.queryByText(/Allow about 300 seconds per \/24 \(600 with an older agent\)/) !== null).toBe(said);
  });

  it('says that an older agent does a quick scan where a full one was asked for', async () => {
    const user = userEvent.setup();
    const note = 'This agent is older than 1.0.5, so it did a quick scan.';
    vi.mocked(agentsApi.runScan).mockResolvedValue({ data: { task_id: TASK_ID, scan_type: 'quick', status: 'running', message: 'ok' } } as never);
    vi.mocked(agentsApi.getScanStatus).mockResolvedValue({ data: baseTask({ status: 'completed', progress: 100, result: { total: 4, note } }) } as never);
    renderWithProviders(<RunScanDialog agentId={AGENT_ID} agentName="laptop_agent" agentStatus="online" supportedScanTypes={['full']} />);
    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    await user.click(screen.getByRole('button', { name: /Start scan/i }));
    expect(await screen.findByText(note)).toBeInTheDocument();
  });

  it('dispatches a scan and shows the progress card', async () => {
    const user = userEvent.setup();
    (agentsApi.runScan as Mock).mockResolvedValue({
      data: {
        task_id: TASK_ID,
        agent_id: AGENT_ID,
        scan_type: 'quick',
        status: 'running',
        dispatched_at: new Date().toISOString(),
        message: 'ok',
      },
    });
    (agentsApi.getScanStatus as Mock).mockResolvedValue({
      data: baseTask({ progress: 35, result: { scanner: 'arp', devices_found: 4 } }),
    });

    renderWithProviders(
      <RunScanDialog
        agentId={AGENT_ID}
        agentName="laptop_agent"
        agentStatus="online"
        supportedScanTypes={['quick']}
      />,
    );

    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    await user.click(screen.getByRole('button', { name: /Start scan/i }));

    await waitFor(() =>
      expect(agentsApi.runScan).toHaveBeenCalledWith(AGENT_ID, {
        scan_type: 'quick',
        targets: undefined,
        timeout_seconds: 300,
      }),
    );

    // Progress card appears with the live data from getScanStatus
    expect(await screen.findByText(/Scanning…/i)).toBeInTheDocument();
    // Its end is announced: the word changes in a live region that was there before.
    expect(screen.getAllByRole('status').map((region) => region.textContent)).toContain('Running');
    await waitFor(() => {
      expect(screen.getByText(/Current scanner/i)).toBeInTheDocument();
      expect(screen.getByText('arp')).toBeInTheDocument();
    });
  });

  it('renders success state when task reaches completed', async () => {
    const user = userEvent.setup();
    (agentsApi.runScan as Mock).mockResolvedValue({
      data: {
        task_id: TASK_ID,
        agent_id: AGENT_ID,
        scan_type: 'quick',
        status: 'running',
        dispatched_at: new Date().toISOString(),
        message: 'ok',
      },
    });
    (agentsApi.getScanStatus as Mock).mockResolvedValue({
      data: baseTask({
        status: 'completed',
        progress: 100,
        completed_at: new Date().toISOString(),
        result: { devices: [{ ip_address: '10.0.0.1' }], total: 1 },
      }),
    });

    const onComplete = vi.fn();
    renderWithProviders(
      <RunScanDialog
        agentId={AGENT_ID}
        agentName="laptop_agent"
        agentStatus="online"
        supportedScanTypes={['quick']}
        onScanComplete={onComplete}
      />,
    );

    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    await user.click(screen.getByRole('button', { name: /Start scan/i }));

    expect(await screen.findByText(/Scan complete/i)).toBeInTheDocument();
    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    // Run-another button surfaces on terminal state
    expect(screen.getByRole('button', { name: /Run another/i })).toBeInTheDocument();
  });

  it('shows failure detail when task fails', async () => {
    const user = userEvent.setup();
    (agentsApi.runScan as Mock).mockResolvedValue({
      data: {
        task_id: TASK_ID,
        agent_id: AGENT_ID,
        scan_type: 'quick',
        status: 'running',
        dispatched_at: new Date().toISOString(),
        message: 'ok',
      },
    });
    (agentsApi.getScanStatus as Mock).mockResolvedValue({
      data: baseTask({
        status: 'failed',
        progress: 25,
        completed_at: new Date().toISOString(),
        error_message: 'scapy not available',
      }),
    });

    renderWithProviders(
      <RunScanDialog
        agentId={AGENT_ID}
        agentName="laptop_agent"
        agentStatus="online"
        supportedScanTypes={['quick']}
      />,
    );

    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    await user.click(screen.getByRole('button', { name: /Start scan/i }));

    expect(await screen.findByText(/Scan failed/i)).toBeInTheDocument();
    expect(screen.getByText('scapy not available')).toBeInTheDocument();
  });

  const dialog = () => renderWithProviders(
    <RunScanDialog agentId={AGENT_ID} agentName="laptop_agent" agentStatus="online" supportedScanTypes={['quick']} />,
  );

  it('does not start a scan with another time limit than the one typed', async () => {
    const user = userEvent.setup();
    dialog();
    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    const limit = await screen.findByLabelText(/Timeout/i);
    await user.clear(limit);
    await user.type(limit, '2400');
    await user.click(screen.getByRole('button', { name: /Start scan/i }));
    expect(limit).toHaveValue(2400);
    expect(agentsApi.runScan).not.toHaveBeenCalled();
  });

  it('a cancelled scan is not shown as one that still runs', async () => {
    const user = userEvent.setup();
    (agentsApi.runScan as Mock).mockResolvedValue({ data: { task_id: TASK_ID, status: 'pending', message: 'ok' } });
    (agentsApi.getScanStatus as Mock).mockResolvedValue({ data: baseTask({ status: 'cancelled', progress: 40 }) });
    dialog();
    await user.click(screen.getByRole('button', { name: /Run scan now/i }));
    await user.click(screen.getByRole('button', { name: /Start scan/i }));
    expect((await screen.findAllByText('Cancelled')).length).toBeGreaterThan(0);
    expect(screen.queryByText(/Scanning/)).not.toBeInTheDocument();
  });

  it('offers no scan to an account that may not change agents: the server refuses it', () => {
    const before = useAuthStore.getState();
    signInAs('viewer', ['agent:read']);
    dialog();
    expect(screen.getByRole('button', { name: /Run scan now/i })).toBeDisabled();
    useAuthStore.setState(before);
  });
});
