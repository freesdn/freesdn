// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Monitoring Tab
 * Real-time CPU/Memory/Network/Disk I/O charts using RRD data
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useQuery } from '@tanstack/react-query';
import {
  XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, Area, AreaChart,
} from 'recharts';
import { Cpu, MemoryStick, Network, HardDrive } from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState } from '@/components/ui/empty-state';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Label } from '@/components/ui/label';
import { hypervisorApi } from '@/lib/api';
import { formatBytes } from './helpers';
import type { HypervisorTabProps } from './types';
import type { HypervisorRRDPoint, HypervisorVM } from '@/lib/api';
import { formatDateTime } from '@/lib/formatLocale';
import { formatDecimal } from '@/lib/number';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useKeptChoice } from '@/hooks/useKeptChoice';
import { getApiErrorMessage } from '@/lib/api/errors';

import { pollUntilFinal } from '@/lib/api/liveRead';
const buildTimeframes = (t: TFunction) => [
  { value: 'hour', label: t('MonitoringTab.timeframes.hour') },
  { value: 'day', label: t('MonitoringTab.timeframes.day') },
  { value: 'week', label: t('MonitoringTab.timeframes.week') },
  { value: 'month', label: t('MonitoringTab.timeframes.month') },
];

/** A time of day says nothing on an axis that spans days: a week or a month gets dates. */
const axisTime = (timeframe: string) => (ts: number): string =>
  formatDateTime(new Date(ts * 1000), timeframe === 'week' || timeframe === 'month' ? 'dayMonth' : 'timeShort');

function MetricChart({
  title,
  icon: Icon,
  data,
  lines,
  yFormatter,
  xFormatter,
}: {
  title: string;
  icon: typeof Cpu;
  data: HypervisorRRDPoint[];
  lines: { key: string; name: string; color: string }[];
  yFormatter?: (v: number) => string;
  xFormatter: (ts: number) => string;
}) {
  const { t } = useTranslation('hypervisor');
  // Points without this chart's figures too: Proxmox records no disk reads and writes for a node.
  if (!data?.some((point) => lines.some((line) => (point as unknown as Record<string, unknown>)[line.key] != null))) {
    return (
      <Card>
        <CardHeader className="pb-2">
          <div className="flex items-center gap-2">
            <Icon className="h-4 w-4 text-muted-foreground" />
            <CardTitle className="text-sm">{title}</CardTitle>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-xs text-muted-foreground py-8 text-center">{t('MonitoringTab.noData')}</p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex items-center gap-2">
          <Icon className="h-4 w-4 text-muted-foreground" />
          <CardTitle className="text-sm">{title}</CardTitle>
          {lines.length > 1 && (
            <ul className="ml-auto flex flex-wrap justify-end gap-x-3 text-xs text-muted-foreground">
              {lines.map((line) => (
                <li key={line.key} className="flex items-center gap-1">
                  <span aria-hidden className="h-2 w-2 rounded-full" style={{ backgroundColor: line.color }} />
                  {line.name}
                </li>
              ))}
            </ul>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <ResponsiveContainer width="100%" height={200}>
          <AreaChart data={data} margin={{ top: 8, right: 5, left: 5, bottom: 5 }}>
            <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
            <XAxis dataKey="time" tickFormatter={xFormatter} tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} interval="preserveStartEnd" />
            <YAxis tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} tickFormatter={yFormatter} width={68} />
            <Tooltip
              labelFormatter={(v) => formatDateTime(new Date((v as number) * 1000))}
              formatter={(v, name) => [yFormatter ? yFormatter(Number(v)) : formatDecimal(Number(v), 2), String(name)]}
              contentStyle={{ fontSize: 12, backgroundColor: 'hsl(var(--card))', border: '1px solid hsl(var(--border))', borderRadius: 8 }}
            />
            {lines.map((line) => (
              <Area
                key={line.key}
                type="monotone"
                dataKey={line.key}
                name={line.name}
                stroke={line.color}
                fill={line.color}
                fillOpacity={0.1}
                strokeWidth={1.5}
                dot={false}
                connectNulls
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  );
}

const DEFAULT_MAX_POINTS = 500;

export function MonitoringTab({ controllerId, nodes }: HypervisorTabProps) {
  const { t } = useTranslation('hypervisor');
  const TIMEFRAMES = buildTimeframes(t);
  const [timeframe, setTimeframe] = useRememberedState<string>('monitoringTimeframe', 'hour');
  const [selectedNode, setSelectedNode] = useRememberedState<string>('monitoringNode', '');
  const [selectedVM, setSelectedVM] = useState<{ node: string; vmid: number; vmType: string } | null>(null);

  // Alert hysteresis settings

  // Persist alert config on change

  // The node picked is remembered; after a switch to another cluster it may not exist there.
  const activeNode = useKeptChoice(nodes.map((n) => n.node), selectedNode);

  // Node RRD data
  const { data: nodeRrdResp, isLoading: nodeRrdLoading, isError: nodeRrdError, error: nodeRrdFailure, refetch: refetchNodeRrd } = useQuery({
    queryKey: ['hypervisor', 'rrd', 'node', controllerId, activeNode, timeframe],
    queryFn: () => hypervisorApi.getNodeRRD(controllerId, activeNode, timeframe, DEFAULT_MAX_POINTS),
    enabled: !!controllerId && !!activeNode && !selectedVM,
    refetchInterval: pollUntilFinal(30_000),
  });
  const nodeRrd = nodeRrdResp?.data || [];

  // VM RRD data
  const { data: vmRrdResp, isLoading: vmRrdLoading, isError: vmRrdError, error: vmRrdFailure, refetch: refetchVmRrd } = useQuery({
    queryKey: ['hypervisor', 'rrd', 'vm', controllerId, selectedVM?.node, selectedVM?.vmid, timeframe],
    queryFn: () => {
      if (selectedVM!.vmType === 'lxc') {
        return hypervisorApi.getContainerRRD(controllerId, selectedVM!.node, selectedVM!.vmid, timeframe, DEFAULT_MAX_POINTS);
      }
      return hypervisorApi.getVMRRD(controllerId, selectedVM!.node, selectedVM!.vmid, timeframe, DEFAULT_MAX_POINTS);
    },
    enabled: !!controllerId && !!selectedVM,
    refetchInterval: pollUntilFinal(30_000),
  });
  const vmRrd = vmRrdResp?.data || [];

  // VMs list for the selector, fetches ALL guest types (QEMU + LXC).
  // Distinct queryKey ('all') so it doesn't collide with the main page's
  // QEMU-only ['hypervisor', 'vms', controllerId] query; sharing that key
  // served the cached qemu-only list here and silently dropped every LXC
  // container from the VM/CT selector.
  const { data: vmsResp } = useQuery({
    queryKey: ['hypervisor', 'vms', controllerId, 'all'],
    queryFn: () => hypervisorApi.getAllVMs(controllerId),
    enabled: !!controllerId,
  });
  const allVMs: HypervisorVM[] = vmsResp?.data || [];

  const rrdData = selectedVM ? vmRrd : nodeRrd;
  const isLoading = selectedVM ? vmRrdLoading : nodeRrdLoading;
  const isError = selectedVM ? vmRrdError : nodeRrdError;

  return (
    <div className="space-y-4">
      {/* Controls */}
      <div className="flex items-center gap-4 flex-wrap">
        <div className="flex items-center gap-2">
          <Label className="text-sm">{t('MonitoringTab.controls.timeframe')}</Label>
          <Select value={timeframe} onValueChange={setTimeframe}>
            <SelectTrigger aria-label={t('MonitoringTab.controls.timeframe')} className="w-auto min-w-[140px] max-w-[280px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {TIMEFRAMES.map((tf) => (
                <SelectItem key={tf.value} value={tf.value}>{tf.label}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {nodes.length > 1 && !selectedVM && (
          <div className="flex items-center gap-2">
            <Label className="text-sm">{t('MonitoringTab.controls.node')}</Label>
            <Select value={activeNode} onValueChange={setSelectedNode}>
              <SelectTrigger aria-label={t('MonitoringTab.controls.node')} className="w-auto min-w-[160px] max-w-[280px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {nodes.map((n) => (
                  <SelectItem key={n.node} value={n.node}>{n.node}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}

        <div className="flex items-center gap-2">
          <Label className="text-sm">{t('MonitoringTab.controls.vmCt')}</Label>
          <Select
            value={selectedVM ? `${selectedVM.node}:${selectedVM.vmType}:${selectedVM.vmid}` : 'none'}
            onValueChange={(v) => {
              if (v === 'none') {
                setSelectedVM(null);
              } else {
                const [node, vmType, vmid] = v.split(':');
                setSelectedVM({ node, vmType, vmid: parseInt(vmid) });
              }
            }}
          >
            <SelectTrigger aria-label={t('MonitoringTab.controls.vmCt')} className="w-auto min-w-[220px] max-w-[280px]">
              <SelectValue placeholder={t('MonitoringTab.controls.nodeMetricsPlaceholder')} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">{t('MonitoringTab.controls.nodeOption', { node: activeNode })}</SelectItem>
              {allVMs.filter((vm) => !vm.template).map((vm) => (
                <SelectItem key={`${vm.node}:${vm.vm_type}:${vm.vmid}`} value={`${vm.node}:${vm.vm_type}:${vm.vmid}`}>
                  {vm.vmid} · {vm.name} ({vm.vm_type === 'lxc' ? 'CT' : 'VM'})
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {isError ? (
        <ErrorState message={getApiErrorMessage(selectedVM ? vmRrdFailure : nodeRrdFailure, t('MonitoringTab.errorState'))} onRetry={() => void (selectedVM ? refetchVmRrd() : refetchNodeRrd())} />
      ) : isLoading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-[250px]" />)}
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <MetricChart
            title={t('MonitoringTab.charts.cpu.title')}
            icon={Cpu}
            data={rrdData}
            xFormatter={axisTime(timeframe)}
            lines={[
              { key: 'cpu', name: t('MonitoringTab.charts.cpu.cpu'), color: 'hsl(var(--primary))' },
            ]}
            yFormatter={(v) => `${(v * 100).toFixed(0)}%`}
          />
          <MetricChart
            title={t('MonitoringTab.charts.memory.title')}
            icon={MemoryStick}
            data={rrdData}
            xFormatter={axisTime(timeframe)}
            lines={[
              { key: 'mem', name: t('MonitoringTab.charts.memory.used'), color: 'hsl(var(--chart-4))' },
              { key: 'maxmem', name: t('MonitoringTab.charts.memory.total'), color: 'hsl(var(--chart-4) / 0.5)' },
            ]}
            yFormatter={(v) => formatBytes(v)}
          />
          <MetricChart
            title={t('MonitoringTab.charts.network.title')}
            icon={Network}
            data={rrdData}
            xFormatter={axisTime(timeframe)}
            lines={[
              { key: 'netin', name: t('MonitoringTab.charts.network.in'), color: 'hsl(var(--success))' },
              { key: 'netout', name: t('MonitoringTab.charts.network.out'), color: 'hsl(var(--warning))' },
            ]}
            yFormatter={(v) => formatBytes(v) + '/s'}
          />
          <MetricChart
            title={t('MonitoringTab.charts.disk.title')}
            icon={HardDrive}
            data={rrdData}
            xFormatter={axisTime(timeframe)}
            lines={[
              { key: 'diskread', name: t('MonitoringTab.charts.disk.read'), color: 'hsl(var(--info))' },
              { key: 'diskwrite', name: t('MonitoringTab.charts.disk.write'), color: 'hsl(var(--destructive))' },
            ]}
            yFormatter={(v) => formatBytes(v) + '/s'}
          />
        </div>
      )}

      {/* The Alert Settings (hysteresis) panel was REMOVED here.

          It presented CPU/memory thresholds and fire/resolve sample counts,
          and wrote them to localStorage under
          `hypervisor-alert-config-<controllerId>`. Nothing anywhere read that
          key back except the form itself -- the values drove no request, no
          rule and no display, so an operator who set 'alert above 80% CPU'
          was told nothing would ever fire only by it never firing.

          It was also actively harmful next to the REAL alerting system:
          Enterprise > Alert Rules plus notification channels, which do work.
          A convincing fake competes with the thing that would have worked.

          Reinstating it means driving real AlertRule rows from these values,
          not restoring the panel. */}
    </div>
  );
}
