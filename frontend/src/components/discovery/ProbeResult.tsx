// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What a deep probe of one host found. The probe runs on the agent and its answer is kept in the agent's task; the list
 * of hosts does not have it. This follows the task until it has ended and shows the answer, or why there is none.
 */
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Loader2, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { ReadProblem } from '@/components/ui/empty-state';
import { agentsApi } from '@/lib/api/agents';

export interface Probe {
  agentId: string;
  taskId: string;
  ip: string;
  /** When it was sent, by the clock of this browser. */
  sentAt: number;
}

const ENDED = new Set(['completed', 'failed', 'cancelled']);
const EVERY_MS = 2_000;
/** The server gives the agent two minutes. After five there is no answer to wait for. */
const WAIT_MS = 5 * 60_000;

/** What the agent says of the host (`DeviceResult.to_dict` in the agent), as far as it is shown. */
const FIELDS = ['hostname', 'mac_address', 'vendor', 'manufacturer', 'model', 'firmware_version', 'serial_number', 'http_title', 'http_server'] as const;

const text = (value: unknown) => (typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '');

export function ProbeResult({ probe, onClose }: { probe: Probe; onClose: () => void }) {
  const { t } = useTranslation('common');
  const read = useQuery({
    queryKey: ['agent-probe', probe.agentId, probe.taskId],
    queryFn: async () => {
      const task = (await agentsApi.getScanStatus(probe.agentId, probe.taskId)).data;
      return { status: task.status, error: task.error_message, devices: task.result?.devices as unknown };
    },
    refetchInterval: ({ state }) =>
      ENDED.has(state.data?.status ?? '') || state.dataUpdatedAt - probe.sentAt > WAIT_MS ? false : EVERY_MS,
  });
  const task = read.data;
  const ended = ENDED.has(task?.status ?? '');
  const devices = (Array.isArray(task?.devices) ? task.devices : []) as Record<string, unknown>[];
  // An answer can be about another address of the same host too: the one asked for comes first.
  const host = devices.find((d) => d?.ip_address === probe.ip) ?? devices[0];
  const ports = Array.isArray(host?.open_ports) ? host.open_ports.map(text).filter(Boolean) : [];
  const facts = host
    ? [
        ...FIELDS.map((field) => ({ field, value: text(host[field]) })),
        { field: 'open_ports' as const, value: ports.join(', ') },
      ].filter(({ value }) => value)
    : [];

  return (
    <section aria-label={t('AgentDiscoveriesTab.probe.title', { ip: probe.ip })} className="rounded-md border p-4 text-sm">
      <div className="flex items-center justify-between gap-2">
        <h3 className="font-medium">{t('AgentDiscoveriesTab.probe.title', { ip: probe.ip })}</h3>
        <Button size="sm" variant="ghost" aria-label={t('common:close')} onClick={onClose}>
          <X className="h-4 w-4" />
        </Button>
      </div>
      <div role="status">
        {!ended && read.isError ? (
          <ReadProblem read={read} message={t('AgentDiscoveriesTab.probe.loadError')} />
        ) : !ended && read.dataUpdatedAt - probe.sentAt > WAIT_MS ? (
          <p className="text-warning">{t('AgentDiscoveriesTab.probe.noReport')}</p>
        ) : !ended ? (
          <p className="flex items-center gap-2 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
            {t('AgentDiscoveriesTab.probe.running')}
          </p>
        ) : task?.status !== 'completed' ? (
          <p className="text-destructive">
            {task?.error || t('AgentDiscoveriesTab.probe.failed')}
          </p>
        ) : facts.length === 0 ? (
          <p className="text-muted-foreground">{t(host ? 'AgentDiscoveriesTab.probe.nothingMore' : 'AgentDiscoveriesTab.probe.noAnswer')}</p>
        ) : null}
      </div>
      {ended && facts.length > 0 && (
        <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
          {facts.map(({ field, value }) => (
            <div key={field} className="contents">
              <dt className="text-muted-foreground">{t(`AgentDiscoveriesTab.probe.fields.${field}`)}</dt>
              <dd className="break-words">{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}
