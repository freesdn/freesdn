// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { AlertTriangle } from 'lucide-react';
import { formatSpan } from '@/lib/duration';
import { formatDateTime } from '@/lib/formatLocale';

/** Proper names, the same in every language; one FreeSDN does not know is shown as the agent says it. */
const LISTENER: Record<string, string> = {
  lldp: 'LLDP', cdp: 'CDP', snmp_trap: 'SNMP trap', syslog: 'Syslog', dhcp: 'DHCP',
};

/** What an agent (1.0.6 or later) says is wrong with it: a clock that is off, and listeners that do not run. */
export function AgentTroubles({ capabilities }: { capabilities: unknown }) {
  const { t } = useTranslation('agents');
  const said = (capabilities ?? {}) as {
    clock_offset_seconds?: number;
    listeners_down?: Array<{ name: string; reason?: string; since?: string | null }>;
  };
  const offset = said.clock_offset_seconds;
  const down = Array.isArray(said.listeners_down) ? said.listeners_down : [];
  if (!offset && down.length === 0) return null;
  return (
    <div role="status" className="flex gap-3 rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
      <div className="min-w-0 space-y-1">
        {!!offset && (
          <p>{t(offset > 0 ? 'AgentDetailPage.troubles.clockAhead' : 'AgentDetailPage.troubles.clockBehind', { time: formatSpan(Math.abs(offset)) })}</p>
        )}
        {down.map((listener) => (
          <p key={listener.name} className="break-words">
            {t('AgentDetailPage.troubles.listenerDown', { name: LISTENER[listener.name] ?? listener.name })}
            {listener.reason && <span className="text-muted-foreground"> {listener.reason}</span>}
            {listener.since && (
              <span className="text-muted-foreground"> ({t('AgentDetailPage.troubles.since', { time: formatDateTime(new Date(listener.since)) })})</span>
            )}
          </p>
        ))}
      </div>
    </div>
  );
}
