// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * MikroTikTopologyTab · neighbor discovery + topology graph.
 *
 * RouterOS detects L2 neighbors via:
 *   - LLDP (IEEE 802.1AB · most common with switches + APs)
 *   - CDP (Cisco)
 *   - MNDP (MikroTik Neighbor Discovery Protocol)
 *
 * Three cards:
 *   - Topology graph (@xyflow/react). One node per discovered neighbor
 *     + the device itself; edges are colored by discovery protocol.
 *     Falls back to an EmptyState if no neighbors are reachable (lab
 *     CHR / isolated network).
 *   - Discovery settings: which protocols are enabled, which interface
 *     scope to discover on. Edit dialog stages
 *     ``mikrotik.system.neighbor.settings``.
 *   - LLDP per-interface table: for each interface that has an LLDP
 *     neighbor, show the neighbor's system-name + port-id + management
 *     address.
 *
 * Layout: the topology has the device at the center and neighbors
 * arranged in a circle around it. The basic layout is fine for the
 * small graphs typical on a single MikroTik device, building a force
 * layout adds complexity and isn't needed at this scale.
 */
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  Controls,
  MarkerType,
  type Node,
  type Edge,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  AlertTriangle,
  Loader2,
  Network,
  Pencil,
  RefreshCw,
  Wifi,
} from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { EmptyState, ErrorState, FailedRead } from '@/components/ui/empty-state';
import { useToast } from '@/hooks/use-toast';
import { editToStage, routerosEdit } from './_shared/routerosEdit';
import {
  getApiErrorMessage,
  mikrotikApi,
  type MikroTikLldpInterface,
  type MikroTikTopologyEdge,
  type MikroTikTopologyNode,
} from '@/lib/api';
import { useResolvedColorMode } from '@/hooks/useResolvedColorMode';
import { neighborPosition } from './topologyLayout';
import { useFlowAriaLabels, labelFlowEdges } from '@/lib/flowAriaLabels';

import { pollUntilFinal } from '@/lib/api/liveRead';
export interface MikroTikTopologyTabProps {
  controllerId: string;
  isActive: boolean;
}

const TOPOLOGY_KEY = (cid: string) => ['mikrotik', cid, 'topology'];
const NEIGHBORS_KEY = (cid: string) => ['mikrotik', cid, 'neighbors'];
const SETTINGS_KEY = (cid: string) => ['mikrotik', cid, 'neighbor-settings'];
const LLDP_KEY = (cid: string) => ['mikrotik', cid, 'lldp-interfaces'];

// One theme chart colour per discovery protocol, so the edges follow light and dark mode.
const PROTOCOL_COLORS: Record<string, string> = {
  lldp: 'hsl(var(--chart-2))',
  cdp: 'hsl(var(--chart-1))',
  mndp: 'hsl(var(--chart-3))',
  unknown: 'hsl(var(--muted-foreground))',
};

function protocolColor(p: string): string {
  return PROTOCOL_COLORS[p.toLowerCase()] ?? PROTOCOL_COLORS.unknown;
}

/** The adapter's names for its four topology reads (`_unwrap(..., name)`), each with a label. */
const TOPOLOGY_READS = ['identity', 'interfaces', 'neighbors', 'lldp_neighbors'] as const;

/**
 * The topology answered with `warnings`: some of its reads failed, so the graph shows only what did answer. Names the
 * reads (never the device's raw error text) and offers a retry.
 */
function PartialTopology({ reads, onRetry }: { reads: string[]; onRetry: () => void }) {
  const { t } = useTranslation('firewall');
  const names = reads.map((r) =>
    (TOPOLOGY_READS as readonly string[]).includes(r) ? t(`MikroTikTopologyTab.graph.partial.reads.${r}`) : r,
  );
  return (
    <div role="alert" className="mb-3 flex flex-wrap items-center gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm">
      <AlertTriangle className="h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
      <span className="flex-1">{t('MikroTikTopologyTab.graph.partial.message', { reads: names.join(', ') })}</span>
      <Button variant="outline" size="sm" onClick={onRetry}>{t('MikroTikTopologyTab.graph.partial.retry')}</Button>
    </div>
  );
}

/** What a discovery settings edit may empty: the protocol (empty = discovery off). */
const DISCOVERY_CLEARABLE: ReadonlySet<string> = new Set(['protocol']);

function asStr(value: unknown): string {
  if (value === undefined || value === null) return '-';
  if (typeof value === 'string') return value || '-';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '-';
}

export function MikroTikTopologyTab({
  controllerId,
  isActive,
}: MikroTikTopologyTabProps) {
  const flowColorMode = useResolvedColorMode();
  const flowAriaLabels = useFlowAriaLabels();
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (adapter_mikrotik_system.py).
  const mayWrite = useMayWrite('network:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const [settingsDialogOpen, setSettingsDialogOpen] = useState(false);
  const [protocolForm, setProtocolForm] = useState<string>('');
  const [scopeForm, setScopeForm] = useState<string>('');

  const topologyQuery = useQuery({
    queryKey: TOPOLOGY_KEY(controllerId),
    queryFn: () => mikrotikApi.buildTopology(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  const neighborsQuery = useQuery({
    queryKey: NEIGHBORS_KEY(controllerId),
    queryFn: () => mikrotikApi.getNeighbors(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  const settingsQuery = useQuery({
    queryKey: SETTINGS_KEY(controllerId),
    queryFn: () => mikrotikApi.getNeighborDiscoverySettings(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  const lldpQuery = useQuery({
    queryKey: LLDP_KEY(controllerId),
    queryFn: () => mikrotikApi.getLldpInterfaces(controllerId),
    enabled: !!controllerId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  const topology = topologyQuery.data?.data;
  // Reads that failed, by the adapter's name: the router node's degraded_reasons, else the "name: error" warnings.
  const partialReads = useMemo(() => {
    const root = topology?.nodes?.find((n) => n.type === 'router' || n.type === 'device');
    if (root?.degraded_reasons?.length) return root.degraded_reasons;
    return (topology?.warnings ?? []).map((w) => w.split(':')[0].trim()).filter(Boolean);
  }, [topology]);
  // Backend returns a bare settings dict (not a {item} envelope).
  const settings = settingsQuery.data?.data;
  // Backend returns a bare LLDP-interface list (not an {items} envelope);
  // ``.items`` on an Array is undefined, so the table rendered empty on
  // routers that really did have LLDP neighbours.
  const lldp = lldpQuery.data?.data ?? [];
  // Backend returns a bare neighbor list; derive the count from its length.
  const neighborCount = neighborsQuery.data?.data?.length ?? 0;

  const updateSettingsMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      mikrotikApi.updateNeighborDiscoverySettings(controllerId, payload),
    onSuccess: () => {
      toast({ title: t('MikroTikTopologyTab.toast.settingsStaged') });
      setSettingsDialogOpen(false);
      queryClient.invalidateQueries({ queryKey: SETTINGS_KEY(controllerId) });
    },
    onError: (err) =>
      toast({
        title: t('MikroTikTopologyTab.toast.settingsStageFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // Build React Flow nodes + edges from the topology response. Memoize
  // to avoid recomputing on every render, the topology only changes
  // when refetched.
  const { rfNodes, rfEdges } = useMemo(() => {
    const responseNodes = topology?.nodes ?? [];
    const responseEdges = topology?.edges ?? [];
    // The router itself (the adapter's `type: "router"`; "device" read before) sits at the origin; neighbours are laid
    // in rows below it. Reading only "device", the router was laid out as one more neighbour.
    const isRoot = (n: MikroTikTopologyNode) => n.type === 'router' || n.type === 'device';
    const deviceNode = responseNodes.find(isRoot);
    const others = responseNodes.filter((n: MikroTikTopologyNode) => !isRoot(n));

    const nodes: Node[] = [];
    if (deviceNode) {
      nodes.push({
        id: deviceNode.id,
        position: { x: 0, y: 0 },
        data: {
          label: deviceNode.label,
        },
        type: 'default',
        style: {
          background: 'hsl(var(--card))',
          color: 'hsl(var(--card-foreground))',
          border: '2px solid hsl(var(--primary))',
          borderRadius: 8,
          padding: '6px 10px',
          fontSize: 12,
        },
      });
    }
    others.forEach((n: MikroTikTopologyNode, i: number) => {
      const pos = neighborPosition(i, others.length);
      nodes.push({
        id: n.id,
        position: pos,
        data: {
          label: [n.label, [n.platform, n.version].filter(Boolean).join(' ')].filter(Boolean).join('\n'),
        },
        type: 'default',
        style: {
          background: 'hsl(var(--card))',
          color: 'hsl(var(--card-foreground))',
          border: '1px solid hsl(var(--border))',
          borderRadius: 6,
          padding: '6px 8px',
          fontSize: 11,
          maxWidth: 180,
          whiteSpace: 'pre-line',
        },
      });
    });

    const edges: Edge[] = responseEdges.map((e: MikroTikTopologyEdge, i: number) => ({
      // An edge without an id (the adapter sends none yet) or a protocol still draws.
      id: e.id || `${e.source}->${e.target}:${e.interface ?? i}`,
      source: e.source,
      target: e.target,
      label: [e.interface, (e.protocol || '').toUpperCase()].filter(Boolean).join(' · '),
      style: { stroke: protocolColor(e.protocol ?? ''), strokeWidth: 2 },
      // The edge carries the protocol colour; its label stays in the text colour, readable on the plate.
      labelStyle: { fontSize: 10, fill: 'hsl(var(--foreground))' },
      labelBgStyle: { fill: 'hsl(var(--card))', fillOpacity: 0.85 },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: protocolColor(e.protocol ?? ''),
      },
    }));

    return { rfNodes: nodes, rfEdges: edges };
  }, [topology]);

  // Seed the settings form whenever the dialog opens or the data
  // refreshes, the operator types over the current values.
  function openSettingsDialog() {
    if (settings) {
      setProtocolForm(asStr(settings.protocol) === '-' ? '' : asStr(settings.protocol));
      setScopeForm(
        asStr(settings['discover-interface-list']) === '-'
          ? ''
          : asStr(settings['discover-interface-list']),
      );
    }
    setSettingsDialogOpen(true);
  }

  function submitSettings() {
    // Only what changed: an emptied protocol or interface list stayed on the router while the page said saved. An
    // empty protocol switches discovery off (RouterOS 7.25.2, main agent's lab check, 3d0db6bf4); an empty interface
    // list the router reads as a name prefix, so it is not staged.
    const current = (value: unknown) => (asStr(value) === '-' ? '' : asStr(value));
    const edit = routerosEdit(
      { protocol: protocolForm.trim(), 'discover-interface-list': scopeForm.trim() },
      settings
        ? { protocol: current(settings.protocol), 'discover-interface-list': current(settings['discover-interface-list']) }
        : {},
      DISCOVERY_CLEARABLE,
    );
    if (!editToStage(edit, t, toast, () => setSettingsDialogOpen(false))) return;
    updateSettingsMut.mutate(edit.payload);
  }

  if (
    topologyQuery.isLoading &&
    neighborsQuery.isLoading &&
    lldpQuery.isLoading
  ) {
    return (
      <div className="flex items-center justify-center py-16 text-muted-foreground">
        <Loader2 className="h-5 w-5 animate-spin mr-2" />
        {t('MikroTikTopologyTab.loading')}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-end">
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            topologyQuery.refetch();
            neighborsQuery.refetch();
            settingsQuery.refetch();
            lldpQuery.refetch();
          }}
        >
          <RefreshCw className="h-4 w-4 mr-1" /> {t('MikroTikTopologyTab.actions.refresh')}
        </Button>
      </div>

      {/* Card 1: Topology graph */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2">
            <Network className="h-4 w-4" /> {t('MikroTikTopologyTab.graph.title')}
          </CardTitle>
          {/* No count before there is an answer: "0 neighbors" stood beside a graph that drew them. */}
          {neighborsQuery.data && (
            <CardDescription>
              {t('MikroTikTopologyTab.graph.description', { count: neighborCount })}
            </CardDescription>
          )}
        </CardHeader>
        <CardContent>
          <FailedRead read={neighborsQuery} className="mb-4" />
          {topologyQuery.isError ? (
            <ErrorState
              message={getApiErrorMessage(
                topologyQuery.error,
                t('MikroTikTopologyTab.graph.loadError'),
              )}
              onRetry={() => topologyQuery.refetch()}
            />
          ) : partialReads.length > 0 && rfNodes.length <= 1 ? (
            // A failed neighbour read is not "no neighbours": say which reads failed instead of the empty state.
            <PartialTopology reads={partialReads} onRetry={() => topologyQuery.refetch()} />
          ) : rfNodes.length <= 1 ? (
            // The adapter always sends the router itself; with nothing else, no neighbour was discovered.
            <EmptyState
              variant="compact"
              title={t('MikroTikTopologyTab.graph.empty.title')}
              description={t('MikroTikTopologyTab.graph.empty.description')}
            />
          ) : (
            <>
            {partialReads.length > 0 && (
              <PartialTopology reads={partialReads} onRetry={() => topologyQuery.refetch()} />
            )}
            <div className="border rounded-md bg-background overflow-hidden">
              <div style={{ height: 420 }}>
              <ReactFlowProvider>
                <ReactFlow
                  className="!bg-background"
                  ariaLabelConfig={flowAriaLabels}
                  colorMode={flowColorMode}
                  nodes={rfNodes}
                  edges={labelFlowEdges(rfEdges, rfNodes)}
                  fitView
                  nodesDraggable={true}
                  nodesConnectable={false}
                  proOptions={{ hideAttribution: true }}
                >
                  <Background gap={16} bgColor="transparent" />
                  <Controls showInteractive={false} />
                </ReactFlow>
              </ReactFlowProvider>
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 border-t text-xs text-muted-foreground">
                <span className="font-medium">{t('MikroTikTopologyTab.graph.legend')}</span>
                {Object.entries(PROTOCOL_COLORS).map(([proto, color]) => (
                  <span key={proto} className="flex items-center gap-1">
                    <span
                      className="inline-block h-2 w-3 rounded-sm"
                      style={{ background: color }}
                    />
                    {proto === 'unknown' ? t('MikroTikTopologyTab.graph.otherProtocol') : proto.toUpperCase()}
                  </span>
                ))}
              </div>
            </div>
            </>
          )}
        </CardContent>
      </Card>

      {/* Card 2: Discovery settings */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2">
                <Wifi className="h-4 w-4" /> {t('MikroTikTopologyTab.settings.title')}
              </CardTitle>
              <CardDescription>
                {t('MikroTikTopologyTab.settings.description')}
              </CardDescription>
            </div>
            <Button
              size="sm"
              variant="outline"
              onClick={openSettingsDialog}
              disabled={!mayWrite || !settings}
            >
              <Pencil className="h-4 w-4 mr-1" aria-hidden="true" /> {t('MikroTikTopologyTab.settings.edit')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {settingsQuery.isError ? (
            <ErrorState
              message={getApiErrorMessage(
                settingsQuery.error,
                t('MikroTikTopologyTab.settings.loadError'),
              )}
              onRetry={() => settingsQuery.refetch()}
            />
          ) : !settings ? (
            <EmptyState
              variant="compact"
              title={t('MikroTikTopologyTab.settings.empty.title')}
              description={t('MikroTikTopologyTab.settings.empty.description')}
            />
          ) : (
            <dl className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm">
              <dt className="text-muted-foreground">{t('MikroTikTopologyTab.settings.protocolsEnabled')}</dt>
              <dd className="font-mono text-xs">{asStr(settings.protocol)}</dd>
              <dt className="text-muted-foreground">{t('MikroTikTopologyTab.settings.interfaceScope')}</dt>
              <dd className="font-mono text-xs">
                {asStr(settings['discover-interface-list'])}
              </dd>
            </dl>
          )}
        </CardContent>
      </Card>

      {/* Card 3: LLDP per-interface */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2">
            <Network className="h-4 w-4" /> {t('MikroTikTopologyTab.lldp.title')}
          </CardTitle>
          <CardDescription>
            {t('MikroTikTopologyTab.lldp.description')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {lldpQuery.isError ? (
            <ErrorState
              message={getApiErrorMessage(
                lldpQuery.error,
                t('MikroTikTopologyTab.lldp.loadError'),
              )}
              onRetry={() => lldpQuery.refetch()}
            />
          ) : lldp.length === 0 ? (
            <EmptyState
              variant="compact"
              title={t('MikroTikTopologyTab.lldp.empty.title')}
              description={t('MikroTikTopologyTab.lldp.empty.description')}
            />
          ) : (
            <div className="border rounded-md overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('MikroTikTopologyTab.lldp.columns.interface')}</TableHead>
                    <TableHead>{t('MikroTikTopologyTab.lldp.columns.systemName')}</TableHead>
                    <TableHead>{t('MikroTikTopologyTab.lldp.columns.portId')}</TableHead>
                    <TableHead>{t('MikroTikTopologyTab.lldp.columns.chassisId')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {lldp.map((row: MikroTikLldpInterface) => (
                    <TableRow key={row['.id'] ?? asStr(row.interface)}>
                      <TableCell className="font-mono text-xs">
                        {asStr(row.interface)}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {asStr(row['system-name'])}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {asStr(row['port-id'])}
                      </TableCell>
                      {/* chassis-id, not management-address: the backend
                          MikroTikLldpInterface schema is extra="forbid" and
                          has no management-address field, so that column was
                          "-" on every row. */}
                      <TableCell className="font-mono text-xs">
                        {asStr(row['chassis-id'])}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Discovery settings dialog */}
      <Dialog
        open={settingsDialogOpen}
        onOpenChange={(open) => {
          if (!open) setSettingsDialogOpen(false);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('MikroTikTopologyTab.dialog.title')}</DialogTitle>
            <DialogDescription>
              {t('MikroTikTopologyTab.dialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); submitSettings(); }}>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="mtk-disc-protocol">{t('MikroTikTopologyTab.dialog.protocolLabel')}</Label>
              <Input verbatim
                id="mtk-disc-protocol"
                value={protocolForm}
                onChange={(e) => setProtocolForm(e.target.value)}
                placeholder="lldp,cdp,mndp"
              />
              <p className="text-xs text-muted-foreground">
                {t('MikroTikTopologyTab.dialog.protocolHelp')}
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="mtk-disc-scope">{t('MikroTikTopologyTab.dialog.scopeLabel')}</Label>
              <Input verbatim
                id="mtk-disc-scope"
                value={scopeForm}
                onChange={(e) => setScopeForm(e.target.value)}
                placeholder="all | LAN | trusted-discovery"
              />
              <p className="text-xs text-muted-foreground">
                {t('MikroTikTopologyTab.dialog.scopeHelp')}
              </p>
            </div>
          </div>
          <Badge variant="secondary">
            {t('MikroTikTopologyTab.dialog.badge')}
          </Badge>
          <DialogFooter>
            <Button type="button"
              variant="outline"
              onClick={() => setSettingsDialogOpen(false)}
            >
              {t('MikroTikTopologyTab.dialog.cancel')}
            </Button>
            <Button
              type="submit"
              disabled={updateSettingsMut.isPending}
            >
              {updateSettingsMut.isPending && (
                <Loader2 className="h-4 w-4 animate-spin mr-1" />
              )}
              {t('MikroTikTopologyTab.dialog.submit')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
