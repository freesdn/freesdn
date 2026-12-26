// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * TopologyDiscoveryTab, React Flow visualization of agent-discovered hosts.
 *
 * Two layers:
 *  - Subnet nodes (one per Site.subnets CIDR) act as group anchors.
 *  - Host nodes attach to their claiming subnet via dashed edges.
 *  - Real LLDP/CDP edges from devices.topology_edges render between
 *    chassis nodes when the agent has captured them.
 *
 * Layout is a simple radial cluster: subnets along a horizontal axis,
 * hosts arranged below their subnet. Good enough for under ~50 hosts;
 * larger sites should run a force-directed layout (deferred to v2).
 */

import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  type Node,
  type Edge,
  type NodeProps,
  Handle,
  Position,
  MarkerType,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { ReadProblem } from '@/components/ui/empty-state';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Cable, RefreshCw, Network, Server, CheckCircle2 } from 'lucide-react';
import {
  discoveryApi,
  type DiscoveryTopologyHostNode,
  type DiscoveryTopologySubnetNode,
} from '@/lib/api/discovery';
import { Link } from 'react-router-dom';
import { useResolvedColorMode } from '@/hooks/useResolvedColorMode';
import { useFlowAriaLabels, labelFlowEdges } from '@/lib/flowAriaLabels';
import { vendorLabel } from '@/components/ui/type-badge';
import { linkEnds, type LinkEndData } from './linkEnds';

interface Props {
  siteId?: string;
}

// ---------- Custom node renderers ----------

interface HostNodeData {
  host: DiscoveryTopologyHostNode;
  [key: string]: unknown;
}

interface SubnetNodeData {
  subnet: DiscoveryTopologySubnetNode;
  [key: string]: unknown;
}

export function HostNodeView({ data }: NodeProps) {
  const { t } = useTranslation('common');
  const host = (data as HostNodeData).host;
  const adopted = host.is_adopted;
  return (
    <div
      // Theme tokens: the node was bg-white with the page's text colour, so
      // in dark mode (the default) its address was light text on white.
      className={`px-3 py-2 rounded border shadow-sm text-xs min-w-[150px] text-card-foreground ${
        adopted
          ? 'bg-success/10 border-success/60'
          : 'bg-card border-border'
      }`}
      data-testid="discovery-host-node"
    >
      <Handle type="target" position={Position.Top} className="!bg-muted-foreground" />
      <div className="flex items-center gap-1.5 font-mono font-medium">
        {adopted ? (
          <CheckCircle2 className="h-3 w-3 text-success" />
        ) : (
          <Server className="h-3 w-3 text-muted-foreground" />
        )}
        {host.ip_address}
      </div>
      {host.hostname ? (
        <div title={host.hostname} className="text-muted-foreground truncate max-w-[140px]">
          {host.hostname}
        </div>
      ) : host.vendor ? (
        <div title={vendorLabel(host.vendor)} className="text-muted-foreground truncate max-w-[140px]">{vendorLabel(host.vendor)}</div>
      ) : null}
      {adopted && host.adopted_device_id ? (
        <Link
          to={`/devices/${host.adopted_device_id}`}
          className="text-[10px] text-success hover:underline"
        >
          {t('TopologyDiscoveryTab.host.managedLink')}
        </Link>
      ) : null}
      <Handle type="source" position={Position.Bottom} className="!bg-muted-foreground" />
    </div>
  );
}

export function SubnetNodeView({ data }: NodeProps) {
  const { t } = useTranslation('common');
  const subnet = (data as SubnetNodeData).subnet;
  return (
    <div className="px-4 py-3 rounded-lg border-2 border-sky-500 bg-sky-500/10 text-card-foreground shadow text-xs min-w-[200px]" data-testid="discovery-subnet-node">
      <Handle
        type="target"
        position={Position.Top}
        className="!bg-sky-500"
      />
      <Handle
        type="source"
        position={Position.Bottom}
        className="!bg-sky-500"
      />
      <div className="flex items-center gap-2 font-semibold">
        <Network className="h-4 w-4 text-sky-600 dark:text-sky-400" />
        {subnet.label}
      </div>
      <div className="text-muted-foreground font-mono mt-0.5">{subnet.cidr}</div>
      <div className="text-muted-foreground mt-1 flex items-center gap-2">
        <span>{t('TopologyDiscoveryTab.subnet.hostCount', { count: subnet.host_count })}</span>
        {subnet.vlan_id ? (
          <Badge variant="outline">
            {t('TopologyDiscoveryTab.subnet.vlanBadge', { id: subnet.vlan_id })}
          </Badge>
        ) : null}
      </div>
    </div>
  );
}

export function LinkEndNodeView({ data }: NodeProps) {
  const { t } = useTranslation('common');
  const { port, name } = data as LinkEndData;
  return (
    <div className="px-3 py-2 rounded border border-dashed border-border bg-card text-card-foreground shadow-sm text-xs" data-testid="discovery-link-end">
      <Handle type="target" position={Position.Top} className="!bg-muted-foreground" />
      <div className="flex items-center gap-1.5 font-medium">
        <Cable className="h-3 w-3 text-muted-foreground" />
        {port ? t('TopologyDiscoveryTab.agentPort', { port }) : name}
      </div>
      <Handle type="source" position={Position.Bottom} className="!bg-muted-foreground" />
    </div>
  );
}

const nodeTypes = {
  host: HostNodeView,
  subnet: SubnetNodeView,
  linkEnd: LinkEndNodeView,
};

// ---------- Layout (simple deterministic placement) ----------

function layoutGraph(
  hosts: DiscoveryTopologyHostNode[],
  subnets: DiscoveryTopologySubnetNode[],
): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = [];
  const HOST_COL_WIDTH = 170;
  const HOST_ROW_HEIGHT = 90;
  const PER_ROW = 5;
  const SUBNET_SPACING = 360;
  const GAP = 40;
  /** From a subnet's left edge to its middle, which its hosts are centred on. */
  const SUBNET_HALF = 100;

  // Hosts: bucket by subnet_id, then lay each bucket out as a grid below the subnet
  const bucketed: Record<string, DiscoveryTopologyHostNode[]> = Object.fromEntries(subnets.map((s) => [s.id, []]));
  const orphans: DiscoveryTopologyHostNode[] = [];
  for (const h of hosts) ((h.subnet_id && bucketed[h.subnet_id]) || orphans).push(h);

  // Subnets in a horizontal row at the top, each as far from the last one as the hosts below them need
  let x = 0;
  let halfOfLast = 0;
  subnets.forEach((s, idx) => {
    const members = bucketed[s.id];
    const half = (Math.min(members.length, PER_ROW) * HOST_COL_WIDTH) / 2;
    if (idx > 0) x += Math.max(SUBNET_SPACING, halfOfLast + half + GAP);
    halfOfLast = half;
    nodes.push({ id: s.id, type: 'subnet', position: { x, y: 0 }, data: { subnet: s }, draggable: true });
    members.forEach((h, i) => {
      nodes.push({
        id: h.id,
        type: 'host',
        position: {
          x: x + SUBNET_HALF - half + (i % PER_ROW) * HOST_COL_WIDTH,
          y: 150 + Math.floor(i / PER_ROW) * HOST_ROW_HEIGHT,
        },
        data: { host: h },
        draggable: true,
      });
    });
  });

  // Orphans (no subnet match) in a column at the far right
  const orphanX = SUBNET_HALF + (subnets.length ? x + Math.max(SUBNET_SPACING, halfOfLast + GAP) : 0);
  orphans.forEach((h, i) => {
    nodes.push({
      id: h.id,
      type: 'host',
      position: { x: orphanX, y: i * HOST_ROW_HEIGHT },
      data: { host: h },
      draggable: true,
    });
  });

  return { nodes, edges: [] };
}

export function TopologyDiscoveryTab({ siteId }: Props) {
  const flowColorMode = useResolvedColorMode();
  const flowAriaLabels = useFlowAriaLabels();
  const { t } = useTranslation('common');
  const read = useQuery({
    queryKey: ['discovery-topology', siteId],
    queryFn: async () => {
      const resp = await discoveryApi.getDiscoveryTopology({
        site_id: siteId,
        include_adopted: true,
      });
      return resp.data;
    },
    enabled: !!siteId,
    refetchInterval: 60_000,
  });
  const { data, isLoading, isError, refetch } = read;

  const { rfNodes, rfEdges } = useMemo(() => {
    if (!data) return { rfNodes: [], rfEdges: [] };
    const hosts = data.nodes.filter(
      (n): n is DiscoveryTopologyHostNode => n.type === 'host',
    );
    const subnets = data.nodes.filter(
      (n): n is DiscoveryTopologySubnetNode => n.type === 'subnet',
    );

    const { nodes } = layoutGraph(hosts, subnets);
    const { links, ends } = linkEnds(data.edges, hosts);
    // The agent's ports go beside the first subnet, so a line down to a host crosses no box; the neighbours that are
    // no host of the list go above the subnets.
    let ports = 0;
    let others = 0;
    ends.forEach((end, id) => {
      const position = end.port ? { x: ++ports * -220, y: 20 } : { x: others++ * 220, y: -130 };
      nodes.push({ id, type: 'linkEnd', position, data: end, draggable: true });
    });

    const edges: Edge[] = [...data.edges.filter((e) => e.type === 'subnet_member'), ...links].map((e) => {
      const isSubnet = e.type === 'subnet_member';
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        animated: isSubnet ? false : true,
        style: isSubnet
          ? { stroke: 'hsl(var(--muted-foreground))', strokeDasharray: '4 4' }
          : { stroke: 'hsl(var(--success))', strokeWidth: 2 },
        markerEnd: isSubnet
          ? undefined
          : { type: MarkerType.ArrowClosed, color: 'hsl(var(--success))' },
        label: isSubnet ? undefined : e.neighbor_port_id,
        labelStyle: { fontSize: 10, fill: 'hsl(var(--muted-foreground))' },
      };
    });

    return { rfNodes: nodes, rfEdges: edges };
  }, [data]);

  if (!siteId) {
    return (
      <Card>
        <CardContent className="p-6 text-sm text-muted-foreground">
          {t('TopologyDiscoveryTab.selectSitePrompt')}
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <CardTitle className="flex flex-wrap items-center gap-2">
            <Network className="h-5 w-5 text-sky-600" />
            {t('TopologyDiscoveryTab.title')}
            {data ? (
              <Badge variant="secondary">
                {t('TopologyDiscoveryTab.countBadge', {
                  hosts: t('Counted.hosts', { count: data.nodes.filter((n) => n.type === 'host').length }),
                  subnets: t('Counted.subnets', { count: data.subnets.length }),
                })}
              </Badge>
            ) : null}
          </CardTitle>
          <div className="flex items-center gap-2">
            <div className="text-xs text-muted-foreground flex items-center gap-3">
              <span className="flex items-center gap-1">
                <span className="inline-block w-3 h-3 rounded bg-success/10 border border-success/60" />
                {t('TopologyDiscoveryTab.legend.adopted')}
              </span>
              <span className="flex items-center gap-1">
                <span className="inline-block w-3 h-3 rounded bg-card border border-border" />
                {t('TopologyDiscoveryTab.legend.discovered')}
              </span>
              <span className="flex items-center gap-1">
                <span className="inline-block w-6 h-0.5 bg-success" />
                {t('TopologyDiscoveryTab.legend.lldp')}
              </span>
            </div>
            <Button aria-label={t('common:refresh')} variant="outline" size="sm" onClick={() => refetch()}>
              <RefreshCw className="h-4 w-4" />
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <ReadProblem read={read} message={t('TopologyDiscoveryTab.error')} className="mb-3" />
        {isError && !data ? null : isLoading ? (
          <div className="text-sm text-muted-foreground p-4">
            {t('TopologyDiscoveryTab.loading')}
          </div>
        ) : !data || data.nodes.length === 0 ? (
          <div className="text-sm text-muted-foreground p-4">
            {t('TopologyDiscoveryTab.empty')}
          </div>
        ) : (
          <div className="h-[600px] border rounded">
            <ReactFlow
              ariaLabelConfig={flowAriaLabels}
              colorMode={flowColorMode}
              nodes={rfNodes}
              edges={labelFlowEdges(rfEdges, rfNodes, (n) => {
                const d = n.data as { subnet?: { cidr?: string }; host?: { hostname?: string | null; ip_address?: string } } & LinkEndData;
                return d.subnet?.cidr ?? d.host?.hostname ?? d.host?.ip_address ?? d.name ?? (d.port ? t('TopologyDiscoveryTab.agentPort', { port: d.port }) : undefined);
              })}
              nodeTypes={nodeTypes}
              fitView
              minZoom={0.2}
              maxZoom={2}
              proOptions={{ hideAttribution: true }}
            >
              <Background gap={20} />
              <Controls />
              <MiniMap pannable zoomable className="max-sm:hidden" />
            </ReactFlow>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
