// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * VPN Topology Visualization
 *
 * React Flow graph that renders sites as nodes and S2S tunnels as edges.
 * Designed to be lazy-loaded inside VPNPage's tab system.
 */

import { useCallback, useMemo, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  Controls,
  MiniMap,
  Handle,
  useNodesState,
  useEdgesState,
  Position,
  MarkerType,
  type Node,
  type Edge,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { useQuery } from '@tanstack/react-query';
import type { SiteToSiteTunnel, Site } from '@/lib/api/types';
import { everySite, everyTunnel } from '@/lib/api/everyRow';
import { ReadProblem } from '@/components/ui/empty-state';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { Network, } from 'lucide-react';
import { useResolvedColorMode } from '@/hooks/useResolvedColorMode';
import { humanizeValue } from '@/lib/statusText';
import { useFlowAriaLabels, labelFlowEdges } from '@/lib/flowAriaLabels';

// ─── Status → color mapping ─────────────────────────────────────────────────

// Theme tokens, so tunnel lines and the minimap follow light and dark mode.
const STATUS_COLORS: Record<string, string> = {
  active: 'hsl(var(--success))',
  error: 'hsl(var(--destructive))',
  disabled: 'hsl(var(--muted-foreground))',
  pending: 'hsl(var(--warning))',
  provisioning: 'hsl(var(--degraded))',
};

// The same states for text: the -text tokens keep the edge labels readable on the light card (green and amber
// lines are about 2:1 there).
const STATUS_TEXT_COLORS: Record<string, string> = {
  active: 'hsl(var(--success-text))',
  error: 'hsl(var(--destructive-text))',
  disabled: 'hsl(var(--muted-foreground))',
  pending: 'hsl(var(--warning-text))',
  provisioning: 'hsl(var(--degraded-text))',
};

const STATUS_BADGE_CLASSES: Record<string, string> = {
  active: 'bg-success/10 text-success border-success/20',
  error: 'bg-destructive/10 text-destructive border-destructive/20',
  disabled: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20',
  pending: 'bg-warning/10 text-warning border-warning/20',
  provisioning: 'bg-info/10 text-info border-info/20',
};

// ─── Types ───────────────────────────────────────────────────────────────────

type SiteNodeData = {
  label: string;
  tunnelCount: number;
  hasError: boolean;
  hasActive: boolean;
};

type SiteFlowNode = Node<SiteNodeData, 'site'>;

// ─── Custom site node ────────────────────────────────────────────────────────

function SiteNode({ data }: NodeProps<SiteFlowNode>) {
  const { t } = useTranslation('vpn');
  return (
    <>
      <Handle
        type="target"
        position={Position.Top}
        className="!w-2 !h-2 !bg-border !border-0 !opacity-0"
      />
      <div
        className={`px-4 py-3 rounded-lg border-2 shadow-sm bg-card text-card-foreground min-w-[140px] max-w-[220px] ${
          data.hasError ? 'border-destructive' : data.hasActive ? 'border-success' : 'border-border'
        }`}
      >
        <div className="flex items-center gap-2 mb-1">
          <Network className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          <div title={data.label} className="font-medium text-sm truncate">{data.label}</div>
        </div>
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-muted-foreground">
            {data.tunnelCount === 1
              ? t('VPNTopologyTab.tunnelCount.one', { count: data.tunnelCount })
              : t('VPNTopologyTab.tunnelCount.other', { count: data.tunnelCount })}
          </span>
        </div>
      </div>
      <Handle
        type="source"
        position={Position.Bottom}
        className="!w-2 !h-2 !bg-border !border-0 !opacity-0"
      />
    </>
  );
}

// Module-level nodeTypes · must be defined outside component to avoid
// re-creating on every render (React Flow requirement).
const nodeTypes = { site: SiteNode };

// ─── Layout helper (circular) ────────────────────────────────────────────────

function circularLayout(count: number, index: number): { x: number; y: number } {
  if (count <= 1) return { x: 400, y: 300 };
  const angle = (2 * Math.PI * index) / count - Math.PI / 2; // start from top
  const radius = Math.min(250, 120 + count * 20);
  return {
    x: 400 + radius * Math.cos(angle),
    y: 300 + radius * Math.sin(angle),
  };
}

// ─── Graph builder ───────────────────────────────────────────────────────────

function buildGraph(
  sites: Site[],
  tunnels: SiteToSiteTunnel[],
  statusLabel: (status: string) => string,
): { nodes: SiteFlowNode[]; edges: Edge[] } {
  // Collect site IDs referenced by tunnels
  const siteIdsInTunnels = new Set<string>();
  for (const t of tunnels) {
    siteIdsInTunnels.add(t.site_a_id);
    siteIdsInTunnels.add(t.site_b_id);
  }

  // Only include sites that participate in at least one tunnel
  const relevantSites = sites.filter((s) => siteIdsInTunnels.has(s.id));

  // Build a map for quick lookup
  const siteMap = new Map<string, Site>();
  for (const s of sites) siteMap.set(s.id, s);

  // Count tunnels per site + detect errors
  const tunnelCounts = new Map<string, number>();
  const errorSites = new Set<string>();
  const activeSites = new Set<string>();
  for (const t of tunnels) {
    tunnelCounts.set(t.site_a_id, (tunnelCounts.get(t.site_a_id) || 0) + 1);
    tunnelCounts.set(t.site_b_id, (tunnelCounts.get(t.site_b_id) || 0) + 1);
    if (t.status === 'error') {
      errorSites.add(t.site_a_id);
      errorSites.add(t.site_b_id);
    }
    if (t.status === 'active') {
      activeSites.add(t.site_a_id);
      activeSites.add(t.site_b_id);
    }
  }

  // Nodes
  const nodes: SiteFlowNode[] = relevantSites.map((site, i) => {
    const pos = circularLayout(relevantSites.length, i);
    return {
      id: site.id,
      type: 'site',
      position: pos,
      data: {
        label: site.name,
        tunnelCount: tunnelCounts.get(site.id) || 0,
        hasError: errorSites.has(site.id),
        hasActive: activeSites.has(site.id),
      },
    };
  });

  // Edges
  const edges: Edge[] = tunnels.map((tunnel) => {
    const color = STATUS_COLORS[tunnel.status] || STATUS_COLORS.disabled;
    const siteA = siteMap.get(tunnel.site_a_id);
    const siteB = siteMap.get(tunnel.site_b_id);
    const labelParts: string[] = [tunnel.status];
    if (siteA && siteB) {
      labelParts.unshift(`${siteA.name} \u2194 ${siteB.name}`);
    }

    return {
      id: tunnel.id,
      source: tunnel.site_a_id,
      target: tunnel.site_b_id,
      label: statusLabel(tunnel.status),
      animated: tunnel.status === 'active' || tunnel.status === 'provisioning',
      style: { stroke: color, strokeWidth: 2 },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color,
        width: 16,
        height: 16,
      },
      labelStyle: {
        fill: STATUS_TEXT_COLORS[tunnel.status] || STATUS_TEXT_COLORS.disabled,
        fontWeight: 600,
        fontSize: 11,
      },
      labelBgStyle: {
        fill: 'hsl(var(--card))',
        fillOpacity: 0.85,
      },
      labelBgPadding: [6, 3] as [number, number],
      labelBgBorderRadius: 4,
    };
  });

  return { nodes, edges };
}

// ─── Inner component (needs ReactFlowProvider wrapper) ───────────────────────

function VPNTopologyInner() {
  const flowColorMode = useResolvedColorMode();
  const flowAriaLabels = useFlowAriaLabels();
  const { t } = useTranslation('vpn');

  // Fetch tunnels
  const tunnelsRead = useQuery({
    queryKey: ['vpn', 'tunnels', { limit: 200 }],
    queryFn: everyTunnel,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  });

  // Fetch sites
  const sitesRead = useQuery({
    queryKey: ['sites', { page_size: 500 }],
    queryFn: everySite,
  });
  const tunnelsData = tunnelsRead.data;
  const sitesData = sitesRead.data;

  const tunnels = useMemo(() => tunnelsData?.tunnels ?? [], [tunnelsData]);
  const sites = useMemo(() => sitesData?.items ?? [], [sitesData]);

  const { nodes: initialNodes, edges: initialEdges } = useMemo(
    () => buildGraph(sites, tunnels, (s) => t(`VPNPage.tunnelStatus.${s}`, { defaultValue: humanizeValue(s) })),
    [sites, tunnels, t],
  );

  const [nodes, setNodes, onNodesChange] = useNodesState<SiteFlowNode>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  // Track which site/tunnel IDs we've seen to avoid resetting positions on refetch
  const prevGraphKey = useRef('');

  // Sync graph only when the actual set of sites/tunnels changes (not on every refetch)
  useEffect(() => {
    const siteIds = initialNodes.map((n) => n.id).sort().join(',');
    const edgeIds = initialEdges.map((e) => e.id).sort().join(',');
    const graphKey = `${siteIds}|${edgeIds}`;
    if (graphKey !== prevGraphKey.current) {
      prevGraphKey.current = graphKey;
      setNodes(initialNodes);
      setEdges(initialEdges);
    } else {
      // Update the states (colours, counts) without resetting node positions
      const fresh = new Map(initialNodes.map((n) => [n.id, n.data]));
      setNodes((current) => current.map((n) => ({ ...n, data: fresh.get(n.id) ?? n.data })));
      setEdges(initialEdges);
    }
  }, [initialNodes, initialEdges, setNodes, setEdges]);

  const isLoading = tunnelsRead.isLoading || sitesRead.isLoading;
  const reads = [tunnelsRead, sitesRead];
  // The read that leaves nothing to draw first; else one whose refresh failed.
  const failed = reads.find((r) => r.isError && !r.data) ?? reads.find((r) => r.isError);

  // MiniMap color callback
  const minimapNodeColor = useCallback(
    (node: Node) => {
      const d = (node as SiteFlowNode).data;
      return d?.hasError ? STATUS_COLORS.error : d?.hasActive ? STATUS_COLORS.active : STATUS_COLORS.disabled;
    },
    [],
  );

  // ── Loading state ────────────────────────────────────────────────────────

  if (isLoading) {
    return (
      <Card>
        <CardContent noOffset className="p-4">
          <Skeleton className="h-[600px] w-full rounded-lg" />
        </CardContent>
      </Card>
    );
  }

  // ── Error state ──────────────────────────────────────────────────────────

  const problem = failed && <ReadProblem read={failed} message={t('VPNTopologyTab.error.title')} />;
  if (failed && !failed.data) return problem;

  // ── Empty state ──────────────────────────────────────────────────────────

  if (tunnels.length === 0) {
    return (
      <div className="space-y-4">
        {problem}
        <Card className="p-12">
          <div className="flex flex-col items-center justify-center text-center">
            <Network className="h-12 w-12 text-muted-foreground/50 mb-4" />
            <h3 className="text-lg font-medium text-foreground mb-2">{t('VPNTopologyTab.empty.title')}</h3>
            <p className="text-muted-foreground max-w-md">
              {t('VPNTopologyTab.empty.description')}
            </p>
          </div>
        </Card>
      </div>
    );
  }

  // ── Summary bar ──────────────────────────────────────────────────────────

  const statusCounts = tunnels.reduce<Record<string, number>>((acc, t) => {
    acc[t.status] = (acc[t.status] || 0) + 1;
    return acc;
  }, {});

  // ── Graph ────────────────────────────────────────────────────────────────

  return (
    <div className="space-y-4">
      {problem}
      {/* Summary badges */}
      <div className="flex items-center gap-3 flex-wrap">
        <span className="text-sm font-medium text-muted-foreground">
          {(nodes.length === 1
            ? t('VPNTopologyTab.summary.site.one', { count: nodes.length })
            : t('VPNTopologyTab.summary.site.other', { count: nodes.length }))}
          {' · '}
          {(tunnels.length === 1
            ? t('VPNTopologyTab.summary.tunnel.one', { count: tunnels.length })
            : t('VPNTopologyTab.summary.tunnel.other', { count: tunnels.length }))}
        </span>
        {Object.entries(statusCounts).map(([status, count]) => (
          <Badge
            key={status}
            variant="outline"
            className={STATUS_BADGE_CLASSES[status] || ''}
          >
            {count} {t(`VPNPage.tunnelStatus.${status}`, { defaultValue: humanizeValue(status) })}
          </Badge>
        ))}
      </div>

      {/* React Flow canvas */}
      <Card className="overflow-hidden">
        <div className="h-[600px] w-full">
          <ReactFlow
            ariaLabelConfig={flowAriaLabels}
            colorMode={flowColorMode}
            nodes={nodes}
            edges={labelFlowEdges(edges, nodes)}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            // Backspace took the selected site off the map, and out of the count above it.
            deleteKeyCode={null}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.3 }}
            proOptions={{ hideAttribution: true }}
            minZoom={0.3}
            maxZoom={2}
            defaultEdgeOptions={{
              type: 'smoothstep',
            }}
          >
            <Background gap={20} size={1} />
            <Controls showInteractive={false} />
            <MiniMap
              nodeColor={minimapNodeColor}
              nodeStrokeWidth={2}
              zoomable
              pannable
              className="!bg-muted/50 !border-border max-sm:hidden"
            />
          </ReactFlow>
        </div>
      </Card>
    </div>
  );
}

// ─── Exported wrapper (ReactFlowProvider is required) ────────────────────────

export default function VPNTopologyTab() {
  return (
    <ReactFlowProvider>
      <VPNTopologyInner />
    </ReactFlowProvider>
  );
}
