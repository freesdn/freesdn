// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * AgentDiscoveriesTab, shows the persistent `devices.discovered_hosts`
 * table populated by remote agents + GUI-triggered scans pushed via
 * POST /discovery/results.
 *
 * Distinct from the "Network Scan" tab (which shows the current scan's
 * results from `discovery_scan_results`). This tab is the cross-scan
 * device queue an operator works from to onboard new hosts.
 */

import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, ExternalLink, Loader2, RefreshCw, Search, Microscope } from 'lucide-react';
import { ReadProblem } from '@/components/ui/empty-state';
import { vendorLabel } from '@/components/ui/type-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { useMayWrite } from '@/components/auth/writeAccess';
import { useSameDevice } from './useSameDevice';
import { ProbeResult, type Probe } from './ProbeResult';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { discoveryApi, type AgentDiscoveredHost } from '@/lib/api/discovery';
import { agentsApi } from '@/lib/api/agents';
import { forgetDeviceLists } from '@/lib/api/deviceLists';
import { useToast } from '@/hooks/use-toast';
import { getApiErrorMessage } from '@/lib/api/errors';
import { readAllPages } from '@/lib/api/readAllPages';
import { textMatches } from '@/lib/search';
import { adoptFailures } from './adoptFailures';
import { adoptHosts } from './adoptHosts';

interface Props {
  siteId?: string;
}

/** The address a known device has in FreeSDN, when this host is another address with the device's own MAC address. No
 * scan moves a device: a router has its MAC address in every network, so the user says whether it moved. */
const movedFrom = (h: AgentDiscoveredHost): string | undefined =>
  h.known_as?.kind === 'device' && h.known_as.ip_address && h.known_as.ip_address !== h.ip_address
    ? h.known_as.ip_address
    : undefined;

export function AgentDiscoveriesTab({ siteId }: Props) {
  const { t } = useTranslation(['common', 'discovery']);
  // The server's own rules: discovery.py for adopting, agents.py for the probe an agent makes.
  const mayAdopt = useMayWrite('discovery:write');
  const mayScan = useMayWrite('discovery:run');
  const mayProbe = useMayWrite('agent:write');
  const sameDevice = useSameDevice();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [showAdopted, setShowAdopted] = useState(false);
  const [filter, setFilter] = useState('');
  // The last probe sent from here; its answer is shown over the list.
  const [probe, setProbe] = useState<Probe | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const read = useQuery({
    queryKey: ['discovered-hosts', siteId, showAdopted],
    queryFn: () => readAllPages<AgentDiscoveredHost>(500, (page) =>
      discoveryApi.listDiscoveredHosts({ site_id: siteId, show_adopted: showAdopted, limit: 500, offset: (page - 1) * 500 })),
    enabled: !!siteId,
    refetchInterval: 30_000,
  });
  const { data: hosts = [], isLoading, refetch } = read;

  const fingerprintMutation = useMutation({
    mutationFn: async (host: AgentDiscoveredHost) => {
      if (!host.discovered_by_agent_id) {
        throw new Error(t('AgentDiscoveriesTab.errors.noAgentForProbe'));
      }
      const agentId = host.discovered_by_agent_id;
      const resp = await agentsApi.fingerprintHost(agentId, host.ip_address);
      // The demo sends nothing, and says so instead of naming a task.
      if (!resp.data.task_id) throw new Error(resp.data.message);
      return { agentId, taskId: resp.data.task_id, ip: host.ip_address, sentAt: Date.now() };
    },
    onSuccess: setProbe,
    onError: (err: any) => {
      toast({
        title: t('AgentDiscoveriesTab.toast.probeFailed.title'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const adoptMutation = useMutation({
    mutationFn: async (toAdopt: AgentDiscoveredHost[]) => {
      // driver_id is omitted intentionally, backend auto-matches per host
      // and falls back to "generic" for hosts that don't score a confident
      // vendor adapter match.
      const devices = toAdopt.map((h) => ({
        ip_address: h.ip_address,
        name: h.hostname || `discovered-${h.ip_address}`,
        site_id: h.site_id,
        device_type: h.device_type || 'other',
        ...(h.mac_address ? { mac_address: h.mac_address } : {}),
      }));
      return adoptHosts(devices);
    },
    onSuccess: (data) => {
      toast({
        title: t('AgentDiscoveriesTab.toast.adoptComplete.title'),
        description: [t('AgentDiscoveriesTab.toast.adoptComplete.description', {
          succeeded: data.succeeded,
          total: data.total,
          failed: data.failed,
        }), adoptFailures(data.results)].filter(Boolean).join('\n'),
        // Stays as long as the reasons take to read.
        variant: data.failed > 0 ? 'destructive' : undefined,
      });
      setSelected(new Set());
      queryClient.invalidateQueries({ queryKey: ['discovered-hosts'] });
      forgetDeviceLists(queryClient);
    },
    onError: (err: any) => {
      toast({
        title: t('AgentDiscoveriesTab.toast.adoptFailed.title'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const filtered = hosts.filter((h) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      h.ip_address.toLowerCase().includes(q) ||
      textMatches(h.mac_address, q) ||
      (h.hostname || '').toLowerCase().includes(q) ||
      (vendorLabel(h.vendor) || '').toLowerCase().includes(q)
    );
  });

  // The server never adopts a host in bulk that is a device already ("This host is X…" on its row settles it).
  const isAdoptable = (h: AgentDiscoveredHost) => !h.is_adopted && h.known_as?.kind !== 'device';
  const adoptable = filtered.filter(isAdoptable);
  const allSelected =
    adoptable.length > 0 && adoptable.every((h) => selected.has(h.id));

  const toggleAll = () => {
    if (allSelected) {
      setSelected(new Set());
    } else {
      setSelected(new Set(adoptable.map((h) => h.id)));
    }
  };

  const toggleRow = (id: string) => {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  };

  const toAdopt = adoptable.filter((h) => selected.has(h.id));
  const adoptSelected = () => {
    if (toAdopt.length === 0) return;
    adoptMutation.mutate(toAdopt);
  };

  if (!siteId) {
    return (
      <Card>
        <CardContent className="p-6 text-sm text-muted-foreground">
          {t('AgentDiscoveriesTab.selectSitePrompt')}
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <CardTitle className="flex items-center gap-2">
            {t('AgentDiscoveriesTab.title')}
            {read.data && <Badge variant="secondary">{hosts.length}</Badge>}
          </CardTitle>
          <div className="flex items-center gap-2">
            <label className="flex items-center gap-2 text-sm text-muted-foreground">
              <Checkbox
                checked={showAdopted}
                onCheckedChange={(v) => setShowAdopted(!!v)}
              />
              {t('AgentDiscoveriesTab.showAdopted')}
            </label>
            <Button aria-label={t('common:refresh')} variant="outline" size="sm" onClick={() => refetch()}>
              <RefreshCw className="h-4 w-4" />
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {/* Who may not scan either reads it at the top of the page. */}
        {mayScan && !mayAdopt && <p className="text-sm text-muted-foreground">{t('discovery:DiscoveryPage.results.adoptNeeds')}</p>}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-48 flex-1 sm:max-w-sm">
            <Search className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input aria-label={t('AgentDiscoveriesTab.filterPlaceholder')}
              placeholder={t('AgentDiscoveriesTab.filterPlaceholder')}
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="pl-8"
            />
          </div>
          <Button
            onClick={adoptSelected}
            disabled={!mayAdopt || toAdopt.length === 0 || adoptMutation.isPending}
          >
            {adoptMutation.isPending ? (
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
            ) : null}
            {toAdopt.length > 0
              ? t('AgentDiscoveriesTab.adoptCount', { count: toAdopt.length })
              : t('AgentDiscoveriesTab.adoptSelected')}
          </Button>
        </div>

        {probe && <ProbeResult key={probe.taskId} probe={probe} onClose={() => setProbe(null)} />}
        <ReadProblem read={read} message={t('AgentDiscoveriesTab.loadError')} className="mb-3" />
        {read.isError && !read.data ? null : isLoading ? (
          <div className="text-sm text-muted-foreground p-4">{t('AgentDiscoveriesTab.loading')}</div>
        ) : filtered.length === 0 ? (
          <div className="text-sm text-muted-foreground p-4">
            {hosts.length > 0 ? t('common:noResults') : t('AgentDiscoveriesTab.empty')}
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={allSelected}
                    disabled={!mayAdopt}
                    onCheckedChange={toggleAll}
                    aria-label={t('AgentDiscoveriesTab.selectAllAria')}
                  />
                </TableHead>
                <TableHead>{t('AgentDiscoveriesTab.columns.ip')}</TableHead>
                <TableHead>{t('AgentDiscoveriesTab.columns.mac')}</TableHead>
                <TableHead>{t('AgentDiscoveriesTab.columns.vendor')}</TableHead>
                <TableHead>{t('AgentDiscoveriesTab.columns.hostname')}</TableHead>
                <TableHead>{t('AgentDiscoveriesTab.columns.sources')}</TableHead>
                <TableHead>{t('AgentDiscoveriesTab.columns.status')}</TableHead>
                <TableHead className="text-right">{t('AgentDiscoveriesTab.columns.probe')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((h) => (
                <TableRow key={h.id} className={h.is_adopted ? 'text-muted-foreground' : ''}>
                  <TableCell>
                    {isAdoptable(h) && (
                      <Checkbox aria-label={t('common:DataTable.selectRowNamed', { name: h.hostname || h.ip_address })}
                        checked={selected.has(h.id)}
                        disabled={!mayAdopt}
                        onCheckedChange={() => toggleRow(h.id)}
                      />
                    )}
                  </TableCell>
                  <TableCell className="font-mono">{h.ip_address}</TableCell>
                  <TableCell className="font-mono text-xs">
                    {h.mac_address || '-'}
                  </TableCell>
                  <TableCell>{vendorLabel(h.vendor) || '-'}</TableCell>
                  <TableCell className="text-xs">{h.hostname || '-'}</TableCell>
                  <TableCell>
                    <div className="flex gap-1 flex-wrap">
                      {(h.discovered_via || []).map((s) => (
                        <Badge key={s} variant="outline" className="text-xs">
                          {s}
                        </Badge>
                      ))}
                    </div>
                  </TableCell>
                  <TableCell>
                    {h.is_adopted ? (
                      h.adopted_device_id ? (
                        <Link
                          to={`/devices/${h.adopted_device_id}`}
                          className="flex items-center gap-1 text-success hover:underline text-xs"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {t('AgentDiscoveriesTab.status.adopted')}
                          <ExternalLink className="h-3 w-3" />
                        </Link>
                      ) : h.known_as ? (
                        // FreeSDN already knows this IP/MAC (a controller
                        // appliance or a controller-synced device), it's
                        // not a brand-new host even if not directly adopted.
                        <span
                          className="flex items-center gap-1 text-xs text-info"
                          title={t('AgentDiscoveriesTab.status.knownTooltip', {
                            name: h.known_as.name,
                            detail: h.known_as.detail,
                          })}
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {t('AgentDiscoveriesTab.status.known', { detail: h.known_as.detail })}
                        </span>
                      ) : (
                        <Badge variant="secondary">{t('AgentDiscoveriesTab.status.adopted')}</Badge>
                      )
                    ) : h.known_as ? (
                      <>
                        {movedFrom(h) ? (
                          <span className="flex min-w-56 items-center gap-1 text-xs text-warning">
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                            {t('AgentDiscoveriesTab.status.moved', { name: h.known_as.name, ip: movedFrom(h) })}
                          </span>
                        ) : (
                          <span
                            className="flex items-center gap-1 text-xs text-info"
                            title={t('AgentDiscoveriesTab.status.knownTooltip', {
                              name: h.known_as.name,
                              detail: h.known_as.detail,
                            })}
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            {t('AgentDiscoveriesTab.status.known', { detail: h.known_as.detail })}
                          </span>
                        )}
                        {h.known_as.kind === 'device' && h.mac_address && sameDevice.allowed && (
                          <Button
                            size="sm"
                            variant="link"
                            className="h-auto whitespace-normal p-0 text-left text-xs"
                            disabled={sameDevice.isPending}
                            onClick={() => void sameDevice.ask(
                              { ip: h.ip_address, mac: h.mac_address!, siteId: h.site_id },
                              { id: h.known_as!.ref_id, name: h.known_as!.name, movedFrom: movedFrom(h) },
                            )}
                          >
                            {t('SameDevice.action', { name: h.known_as.name })}
                          </Button>
                        )}
                      </>
                    ) : (
                      <Badge variant="outline">{t('AgentDiscoveriesTab.status.new')}</Badge>
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    {h.discovered_by_agent_id ? (
                      <DisabledReason reason={mayProbe ? undefined : t('discovery:DiscoveryPage.results.probeNeeds')}>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={t('discovery:DiscoveryPage.actionOn', { action: t('AgentDiscoveriesTab.probeTooltip'), name: h.hostname || h.ip_address })}
                          title={t('AgentDiscoveriesTab.probeTooltip')}
                          onClick={() => fingerprintMutation.mutate(h)}
                          disabled={
                            !mayProbe || (fingerprintMutation.isPending
                            && fingerprintMutation.variables?.id === h.id)
                          }
                        >
                          <Microscope className="h-4 w-4" />
                        </Button>
                      </DisabledReason>
                    ) : null}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
