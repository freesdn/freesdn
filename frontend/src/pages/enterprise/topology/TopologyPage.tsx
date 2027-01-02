// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Enterprise Network Topology
 *
 * Interactive topology visualization built on @xyflow/react:
 *  - Smooth mousewheel zoom + pinch-to-zoom + click-and-drag pan
 *  - MiniMap with status-colored nodes for navigation
 *  - Rich custom nodes with device icons, status indicators, health badges
 *  - Custom edges with port labels, speed badges, animated flow
 *  - Search / filter to highlight devices in the graph
 *  - Layout algorithms (hierarchical, force-directed, auto) via backend
 *  - Fullscreen mode, PNG export, layout persistence
 *  - Slide-in device detail panel with connections & quick actions
 */

import { useState, useCallback, useMemo, useEffect, useRef, memo } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText, humanizeValue } from '@/lib/statusText';
import { Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  ReactFlow,
  ReactFlowProvider,
  Controls,
  MiniMap,
  Background,
  BackgroundVariant,
  Panel,
  Handle,
  Position,
  BaseEdge,
  EdgeLabelRenderer,
  getSmoothStepPath,
  useReactFlow,
  useNodesState,
  useEdgesState,
  useNodesInitialized,
  type Node,
  type Edge,
  type NodeProps,
  type EdgeProps,
  type OnNodesChange,
  type OnEdgesChange,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { toBlob } from 'html-to-image';
import { topologyApi, deviceControlApi } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { useSiteStore } from '@/stores/siteStore';
import { useTimeoutSlot } from '@/hooks/use-timeout-slot';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import type { TopologyNode as APITopologyNode, TopologyGraph } from '@/lib/api';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { restartPermission } from '@/lib/restartPermission';
import { deviceAnswers } from '@/pages/devices/deviceAnswers';
import { PageHeader } from '@/components/layout';
import { StatsGrid } from '@/components/ui/stats-grid';
import { formatLocale } from '@/lib/formatLocale';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { SearchBar } from '@/components/ui/search-bar';
import { Label } from '@/components/ui/label';
import { Card, CardContent } from '@/components/ui/card';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription,
} from '@/components/ui/sheet';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Tooltip, TooltipContent, TooltipProvider, TooltipTrigger,
} from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import {
  Activity, HardDrive, Wifi, Router, Globe, Shield, Camera, Video,
  DoorOpen, Radio, Phone, Cpu, Zap, Server,
  Network, Layers, Save, Download, Maximize2, Minimize2,
  Power, ExternalLink, RefreshCw, ChevronRight,
} from 'lucide-react';
import { useResolvedColorMode } from '@/hooks/useResolvedColorMode';
import { useFlowAriaLabels, labelFlowEdges } from '@/lib/flowAriaLabels';
import { formatPercent } from '@/lib/number';
import { localDate } from '@/lib/localInput';
import { fileNamePart, saveFile } from '@/lib/saveFile';
import { mapPicture } from './mapPicture';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { linkSpeed } from './linkSpeed';


/* ═══════════════════════════════════════════════════════════════════════════
   Constants
   ═══════════════════════════════════════════════════════════════════════════ */

// `labelKey` is a suffix under `TopologyPage.deviceTypes.*`; it is translated at
// each render site via t(`TopologyPage.deviceTypes.${labelKey}`). Cannot call
// t() here because this constant lives at module scope.
const DEVICE_TYPE_META: Record<string, { icon: typeof Server; labelKey: string; color: string }> = {
  switch:         { icon: HardDrive,  labelKey: 'switch',         color: 'text-blue-500' },
  access_point:   { icon: Wifi,       labelKey: 'access_point',   color: 'text-indigo-500' },
  router:         { icon: Router,     labelKey: 'router',         color: 'text-teal-500' },
  gateway:        { icon: Globe,      labelKey: 'gateway',        color: 'text-cyan-500' },
  firewall:       { icon: Shield,     labelKey: 'firewall',       color: 'text-rose-500' },
  camera:         { icon: Camera,     labelKey: 'camera',         color: 'text-violet-500' },
  nvr:            { icon: Video,      labelKey: 'nvr',            color: 'text-purple-500' },
  dvr:            { icon: Video,      labelKey: 'dvr',            color: 'text-purple-400' },
  access_control: { icon: DoorOpen,   labelKey: 'access_control', color: 'text-amber-500' },
  intercom:       { icon: Radio,      labelKey: 'intercom',       color: 'text-orange-500' },
  voip_phone:     { icon: Phone,      labelKey: 'voip_phone',     color: 'text-green-500' },
  pbx:            { icon: Phone,      labelKey: 'pbx',            color: 'text-emerald-500' },
  server:         { icon: Cpu,        labelKey: 'server',         color: 'text-muted-foreground' },
  iot:            { icon: Zap,        labelKey: 'iot',            color: 'text-yellow-500' },
  sensor:         { icon: Activity,   labelKey: 'sensor',         color: 'text-lime-500' },
  ap:             { icon: Wifi,       labelKey: 'access_point',   color: 'text-indigo-500' },
  other:          { icon: Server,     labelKey: 'other',          color: 'text-muted-foreground' },
};

// Theme tokens, so nodes, links, minimap and legend follow light and dark mode.
const STATUS_COLORS: Record<string, string> = {
  online: 'hsl(var(--success))',
  offline: 'hsl(var(--destructive))',
  degraded: 'hsl(var(--degraded))',
  unknown: 'hsl(var(--muted-foreground))',
};

const STATUS_BG: Record<string, string> = {
  online: 'bg-success',
  offline: 'bg-destructive',
  degraded: 'bg-warning',
  unknown: 'bg-muted-foreground',
};

const LAYER_Y: Record<string, number> = {
  core: 0,
  distribution: 1,
  access: 2,
  edge: 3,
};


/* ═══════════════════════════════════════════════════════════════════════════
   Types
   ═══════════════════════════════════════════════════════════════════════════ */

type DeviceNodeData = {
  label: string;
  device_type: string;
  status: string;
  ip_address: string | null;
  mac_address: string | null;
  model: string | null;
  health_score: number | null;
  health_status: string | null;
  layer: string | null;
  site_name: string | null;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  metadata: Record<string, any>;
  showHealth: boolean;
  dimmed: boolean;
};

type DeviceFlowNode = Node<DeviceNodeData, 'device'>;

type TopologyEdgeData = {
  source_port: string | null;
  target_port: string | null;
  speed: string | null;
  status: string;
  link_type: string;
  discovered_via: string | null;
  /** One link of a large map. */
  plain?: boolean;
};

type TopologyFlowEdge = Edge<TopologyEdgeData, 'topology'>;

/** `layout_run` marks the answer of a layout the user chose, with the time it came: new for each choice. */
type PlacedGraph = TopologyGraph & { layout_run?: number };

/**
 * From this many devices or links on, the map draws only what is in view, and its links neither move nor blur what is
 * behind their labels. With 622 linked devices all of that held the page for 2 s and could end the browser tab.
 */
const LARGE_MAP = 150;
const isLarge = (graph: TopologyGraph) => graph.nodes.length > LARGE_MAP || graph.edges.length > LARGE_MAP;


/* ═══════════════════════════════════════════════════════════════════════════
   Custom Node: DeviceNode
   ═══════════════════════════════════════════════════════════════════════════ */

const DeviceNode = memo(function DeviceNode({ data, selected }: NodeProps<DeviceFlowNode>) {
  const { t } = useTranslation('enterprise');
  const meta = DEVICE_TYPE_META[data.device_type] || DEVICE_TYPE_META.other;
  const Icon = meta.icon;
  const statusColor = STATUS_COLORS[data.status] || STATUS_COLORS.unknown;
  const statusBg = STATUS_BG[data.status] || STATUS_BG.unknown;

  const healthColor =
    data.health_score == null ? '' :
    data.health_score >= 80 ? 'text-success bg-success/10' :
    data.health_score >= 50 ? 'text-warning bg-warning/10' :
    'text-destructive bg-destructive/10';

  const portCount = data.metadata?.port_count as number | undefined;
  const clientCount = data.metadata?.client_count as number | undefined;

  return (
    <TooltipProvider delayDuration={300}>
      <Tooltip>
        <TooltipTrigger asChild>
          <div
            className={cn(
              // The server puts the boxes of one row 180 px apart (topology_layout.py): a long name made a box 196 px
              // wide, and the next box covered its state.
              'relative px-2.5 py-2 rounded-lg border-2 bg-background shadow-md transition-all min-w-[156px] max-w-[168px]',
              selected ? 'border-primary ring-2 ring-primary/30 shadow-lg shadow-primary/10' : 'border-border',
              data.dimmed && 'opacity-20',
            )}
          >
            {/* Top handle */}
            <Handle type="target" position={Position.Top} className="!w-2 !h-2 !bg-border !border-0 !opacity-0" />

            {/* Status dot */}
            <span
              className={cn('absolute top-2 right-2 w-2.5 h-2.5 rounded-full', statusBg)}
              style={{ boxShadow: `0 0 6px ${statusColor}40` }}
            />

            {/* Main content */}
            <div className="flex items-center gap-2 mb-1">
              <div className={cn('flex items-center justify-center w-8 h-8 rounded-md bg-muted shrink-0')}>
                <Icon className={cn('h-4.5 w-4.5', meta.color)} />
              </div>
              <div className="min-w-0 pr-3">
                <p title={data.label} className="text-[12px] font-semibold leading-tight truncate">
                  {data.label}
                </p>
                {data.ip_address && (
                  <p title={data.ip_address} className="text-[10px] text-muted-foreground font-mono leading-tight truncate">
                    {data.ip_address}
                  </p>
                )}
              </div>
            </div>

            {/* Bottom row: health + port/client count */}
            {(data.showHealth && data.health_score != null) || portCount || clientCount ? (
              <div className="flex items-center justify-between mt-1 gap-2">
                {data.showHealth && data.health_score != null ? (
                  <span className={cn('text-[9px] font-bold px-1.5 py-0.5 rounded-full', healthColor)}>
                    {formatPercent(data.health_score, 0)}
                  </span>
                ) : <span />}
                <div className="flex items-center gap-1.5">
                  {data.device_type === 'switch' && portCount != null && (
                    <span className="text-[9px] text-muted-foreground bg-muted px-1.5 py-0.5 rounded-full">
                      {portCount}P
                    </span>
                  )}
                  {(data.device_type === 'access_point' || data.device_type === 'ap') && clientCount != null && (
                    <span className="text-[9px] text-muted-foreground bg-muted px-1.5 py-0.5 rounded-full">
                      {clientCount}C
                    </span>
                  )}
                </div>
              </div>
            ) : null}

            {/* Bottom handle */}
            <Handle type="source" position={Position.Bottom} className="!w-2 !h-2 !bg-border !border-0 !opacity-0" />
          </div>
        </TooltipTrigger>
        <TooltipContent side="right" className="max-w-[240px]">
          <div className="space-y-1">
            <p className="font-semibold text-sm">{data.label}</p>
            <p className="text-xs text-muted-foreground">{t(`TopologyPage.deviceTypes.${meta.labelKey}`)}</p>
            {data.ip_address && <p className="text-xs font-mono">{data.ip_address}</p>}
            {data.mac_address && <p className="text-xs font-mono uppercase">{data.mac_address}</p>}
            {data.model && <p className="text-xs">{data.model}</p>}
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: statusColor }} />
              <span className="text-xs">{statusText(t, data.status)}</span>
            </div>
            {data.health_score != null && (
              <p className="text-xs">{t('TopologyPage.node.health', { value: Math.round(data.health_score) })}</p>
            )}
            {data.layer && (
              <p className="text-xs">
                {t('TopologyPage.node.layer', { layer: t(`TopologyPage.layers.${data.layer}`, { defaultValue: humanizeValue(data.layer) }) })}
              </p>
            )}
          </div>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
});


/* ═══════════════════════════════════════════════════════════════════════════
   Custom Edge: TopologyLinkEdge
   ═══════════════════════════════════════════════════════════════════════════ */

function TopologyLinkEdge({
  id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, data, style,
}: EdgeProps<TopologyFlowEdge>) {
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, borderRadius: 8,
  });

  const status = data?.status || 'unknown';
  const color = status === 'up' ? STATUS_COLORS.online : status === 'down' ? STATUS_COLORS.offline : STATUS_COLORS.unknown;
  const { mbps: speedNum, label: speedLabel } = linkSpeed(data?.speed);
  const strokeWidth = speedNum >= 10000 ? 3 : speedNum >= 1000 ? 2 : 1.5;

  const hasLabel = data?.source_port || data?.target_port || speedLabel;
  const portLabel = data?.source_port && data?.target_port
    ? `${data.source_port} → ${data.target_port}`
    : data?.source_port || data?.target_port || '';


  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        style={{
          ...style,
          stroke: color,
          strokeWidth,
          strokeDasharray: status === 'down' ? '6 4' : undefined,
        }}
      />
      {hasLabel && (
        <EdgeLabelRenderer>
          <div
            className={cn(
              'border border-border rounded px-1.5 py-0.5 flex items-center gap-1.5 pointer-events-auto',
              data?.plain ? 'bg-background/95' : 'bg-background/80 backdrop-blur-sm',
            )}
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              fontSize: '9px',
              lineHeight: 1,
            }}
          >
            {portLabel && (
              <span className="text-muted-foreground font-mono">{portLabel}</span>
            )}
            {speedLabel && (
              <span
                className="font-bold px-1 py-px rounded-sm text-white"
                style={{ backgroundColor: color, fontSize: '8px' }}
              >
                {speedLabel}
              </span>
            )}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}


/* ═══════════════════════════════════════════════════════════════════════════
   Module-level nodeTypes / edgeTypes (MUST be outside component)
   ═══════════════════════════════════════════════════════════════════════════ */

const nodeTypes = { device: DeviceNode };
const edgeTypes = { topology: TopologyLinkEdge };


/* ═══════════════════════════════════════════════════════════════════════════
   Auto-layout · tree-based hierarchical topology layout

   Builds a true network topology tree using edge connections:
     1. Finds root nodes (gateways/routers/core, or highest-priority devices)
     2. BFS from roots to assign depth levels
     3. Centers children under their parent for a balanced tree
     4. Orphan nodes (no connections) are placed in a row at the bottom
   ═══════════════════════════════════════════════════════════════════════════ */

/** Device type priority · lower = closer to root / upstream */
const DEVICE_PRIORITY: Record<string, number> = {
  gateway: 0, router: 1, firewall: 2,
  switch: 3, server: 4, pbx: 4,
  nvr: 5, dvr: 5, access_point: 5, ap: 5,
  camera: 6, access_control: 6, intercom: 6, voip_phone: 6,
  iot: 7, sensor: 7, other: 8,
};

/** A device matches the toolbar search on its name, address, type, status, MAC or model (`q` is lowercased). */
function nodeMatchesSearch(n: APITopologyNode, q: string): boolean {
  return [n.label, n.ip_address, n.device_type, n.status, n.mac_address, n.model].some((v) =>
    v?.toLowerCase().includes(q),
  );
}

function computeAutoPositions(
  apiNodes: APITopologyNode[],
  apiEdges: { source_id: string; target_id: string }[],
): Record<string, { x: number; y: number }> {
  if (apiNodes.length === 0) return {};

  const NODE_W = 200;
  const GAP_X = 50;
  const GAP_Y = 120;
  const PADDING = 60;

  // Build adjacency list (undirected)
  const adj = new Map<string, Set<string>>();
  const nodeMap = new Map<string, APITopologyNode>();
  for (const n of apiNodes) {
    nodeMap.set(n.id, n);
    adj.set(n.id, new Set());
  }
  for (const e of apiEdges) {
    adj.get(e.source_id)?.add(e.target_id);
    adj.get(e.target_id)?.add(e.source_id);
  }

  // Priority for a node: use explicit layer first, then device type
  function nodePriority(n: APITopologyNode): number {
    if (n.layer && LAYER_Y[n.layer] != null) return LAYER_Y[n.layer];
    return DEVICE_PRIORITY[n.device_type] ?? 8;
  }

  // Separate connected components and orphans
  const visited = new Set<string>();
  const positions: Record<string, { x: number; y: number }> = {};

  // Find all connected components via BFS
  const components: string[][] = [];
  for (const n of apiNodes) {
    if (visited.has(n.id)) continue;
    const neighbors = adj.get(n.id);
    if (!neighbors || neighbors.size === 0) continue; // orphan · handle later
    const component: string[] = [];
    const queue = [n.id];
    visited.add(n.id);
    while (queue.length > 0) {
      const cur = queue.shift()!;
      component.push(cur);
      for (const neighbor of adj.get(cur) || []) {
        if (!visited.has(neighbor)) {
          visited.add(neighbor);
          queue.push(neighbor);
        }
      }
    }
    components.push(component);
  }

  // Orphans: no edges at all
  const orphans = apiNodes.filter((n) => !visited.has(n.id));

  // Layout each connected component as a tree
  let componentOffsetX = PADDING;
  let globalMaxY = PADDING;

  for (const component of components) {
    // Pick root: lowest priority value (most "upstream")
    const root = component.reduce((best, id) => {
      const bp = nodePriority(nodeMap.get(best)!);
      const cp = nodePriority(nodeMap.get(id)!);
      return cp < bp ? id : best;
    }, component[0]);

    // BFS from root to assign depth, directing edges parent→child
    const depth = new Map<string, number>();
    const children = new Map<string, string[]>();
    depth.set(root, 0);
    const bfsQueue = [root];
    let maxDepth = 0;

    while (bfsQueue.length > 0) {
      const cur = bfsQueue.shift()!;
      const curDepth = depth.get(cur)!;
      const kids: string[] = [];
      for (const neighbor of adj.get(cur) || []) {
        if (!depth.has(neighbor)) {
          depth.set(neighbor, curDepth + 1);
          maxDepth = Math.max(maxDepth, curDepth + 1);
          bfsQueue.push(neighbor);
          kids.push(neighbor);
        }
      }
      // Sort children: place switches/routers toward center, APs/cameras outward
      kids.sort((a, b) => nodePriority(nodeMap.get(a)!) - nodePriority(nodeMap.get(b)!));
      children.set(cur, kids);
    }

    // Bottom-up pass: compute subtree width for each node
    const subtreeWidth = new Map<string, number>();
    function calcWidth(id: string): number {
      const kids = children.get(id) || [];
      if (kids.length === 0) {
        subtreeWidth.set(id, NODE_W);
        return NODE_W;
      }
      const total = kids.reduce((sum, k) => sum + calcWidth(k), 0) + GAP_X * (kids.length - 1);
      const w = Math.max(NODE_W, total);
      subtreeWidth.set(id, w);
      return w;
    }
    const treeW = calcWidth(root);

    // Top-down pass: assign x positions by centering children under parent
    function assignPositions(id: string, left: number, top: number) {
      const w = subtreeWidth.get(id) || NODE_W;
      positions[id] = { x: left + (w - NODE_W) / 2, y: top };

      const kids = children.get(id) || [];
      if (kids.length === 0) return;
      let childLeft = left;
      for (const kid of kids) {
        const kidW = subtreeWidth.get(kid) || NODE_W;
        assignPositions(kid, childLeft, top + GAP_Y);
        childLeft += kidW + GAP_X;
      }
    }
    assignPositions(root, componentOffsetX, PADDING);
    globalMaxY = Math.max(globalMaxY, PADDING + maxDepth * GAP_Y);

    componentOffsetX += treeW + GAP_X * 3; // gap between components
  }

  // Orphans row at the bottom, below all tree components
  if (orphans.length > 0) {
    const orphanY = globalMaxY + GAP_Y * 1.5;
    const totalW = orphans.length * (NODE_W + GAP_X);
    const startX = Math.max(PADDING, (componentOffsetX - totalW) / 2);
    orphans.forEach((n, i) => {
      positions[n.id] = {
        x: startX + i * (NODE_W + GAP_X),
        y: orphanY,
      };
    });
  }

  return positions;
}


/* ═══════════════════════════════════════════════════════════════════════════
   TopologyCanvas · inner component that uses useReactFlow()
   ═══════════════════════════════════════════════════════════════════════════ */

function TopologyCanvas({
  graph,
  savedPositions,
  savedViewport,
  showHealth,
  searchQuery,
  selectedNodeId,
  onNodeSelect,
  onNodesRef,
  onViewportRef,
  onMoved,
  colorMode,
}: {
  graph: PlacedGraph;
  savedPositions: Record<string, { x: number; y: number; pinned: boolean }> | null;
  savedViewport: { x: number; y: number; zoom: number } | null;
  showHealth: boolean;
  searchQuery: string;
  selectedNodeId: string | null;
  onNodeSelect: (id: string | null) => void;
  onNodesRef: React.MutableRefObject<DeviceFlowNode[]>;
  onViewportRef: React.MutableRefObject<{ x: number; y: number; zoom: number }>;
  /** The user moved a device, so the map is no longer the layout that was chosen. */
  onMoved: () => void;
  colorMode: 'dark' | 'light';
}) {
  const { t } = useTranslation('enterprise');
  const flowAriaLabels = useFlowAriaLabels();
  // Enter opens a device here, and nothing on the map can be deleted: not what React Flow says of its keys.
  const ariaLabels = useMemo(() => {
    const keys = t('TopologyPage.node.keys');
    return { ...flowAriaLabels, 'node.a11yDescription.default': keys, 'node.a11yDescription.keyboardDisabled': keys };
  }, [flowAriaLabels, t]);
  const reactFlow = useReactFlow();
  const fitting = useTimeoutSlot();
  const restoring = useTimeoutSlot();
  const [nodes, setNodes, onNodesChange] = useNodesState<DeviceFlowNode>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<TopologyFlowEdge>([]);
  const nodesInitialized = useNodesInitialized();
  const initialFitDone = useRef(false);
  const appliedLayout = useRef<number | undefined>(undefined);

  // Keep parent ref in sync
  useEffect(() => {
    onNodesRef.current = nodes;
  }, [nodes, onNodesRef]);

  // Map API data → React Flow nodes/edges
  useEffect(() => {
    // Only a layout the user just chose moves devices that are already on the map. A refetch brings the saved or
    // computed positions again every 30 s: following it threw away what the user had dragged.
    const layoutChosen = graph.layout_run !== undefined && graph.layout_run !== appliedLayout.current;
    if (layoutChosen) appliedLayout.current = graph.layout_run;

    const autoPos = computeAutoPositions(graph.nodes, graph.edges);
    const search = searchQuery.toLowerCase().trim();

    const flowNodes: DeviceFlowNode[] = graph.nodes.map((n) => {
      // A chosen layout comes with its own positions; the saved ones would hide it.
      const saved = graph.layout_run === undefined ? savedPositions?.[n.id] : undefined;
      const pos = saved
        ? { x: saved.x, y: saved.y }
        : n.x != null && n.y != null
          ? { x: n.x, y: n.y }
          : autoPos[n.id] || { x: 0, y: 0 };

      const dimmed = search.length > 0 && !nodeMatchesSearch(n, search);

      return {
        id: n.id,
        type: 'device' as const,
        // The state is a coloured dot on the map.
        ariaLabel: [n.label, t(`TopologyPage.deviceTypes.${(DEVICE_TYPE_META[n.device_type] || DEVICE_TYPE_META.other).labelKey}`), statusText(t, n.status)].join(', '),
        position: pos,
        data: {
          label: n.label,
          device_type: n.device_type,
          status: n.status,
          ip_address: n.ip_address,
          mac_address: n.mac_address,
          model: n.model,
          health_score: n.health_score,
          health_status: n.health_status,
          layer: n.layer,
          site_name: n.site_name,
          metadata: n.metadata,
          showHealth,
          dimmed,
        },
        draggable: true,
        selected: n.id === selectedNodeId,
      };
    });

    const plain = isLarge(graph);
    const flowEdges: TopologyFlowEdge[] = graph.edges.map((e) => ({
      id: e.id,
      source: e.source_id,
      target: e.target_id,
      type: 'topology' as const,
      animated: e.status === 'up' && !plain,
      data: {
        source_port: e.source_port,
        target_port: e.target_port,
        speed: e.speed,
        status: e.status,
        link_type: e.link_type,
        discovered_via: e.discovered_via,
        plain,
      },
    }));

    // Update the data, keep every position on screen unless a layout was chosen; a new device gets its own. The rest of
    // the node stays too: it holds the measured size and whether it is being dragged right now.
    setNodes((prev) => {
      const prevMap = new Map(prev.map((n) => [n.id, n]));
      return flowNodes.map((fn) => {
        const existing = prevMap.get(fn.id);
        return existing ? { ...existing, ...fn, position: layoutChosen ? fn.position : existing.position } : fn;
      });
    });
    setEdges(flowEdges);
    // The new positions can lie outside of what the user looks at.
    if (layoutChosen) fitting.schedule(() => { void reactFlow.fitView({ padding: 0.15, duration: 400 }); }, 50);
  }, [graph, savedPositions, showHealth, searchQuery, selectedNodeId, setNodes, setEdges, reactFlow, fitting, t]);

  // Restore saved viewport
  useEffect(() => {
    if (savedViewport && savedViewport.zoom) {
      restoring.schedule(() => {
        reactFlow.setViewport(savedViewport, { duration: 300 });
      }, 100);
    }
  }, [savedViewport, reactFlow, restoring]);

  // Auto fit-view on first initialization (only if no saved layout)
  useEffect(() => {
    if (nodesInitialized && !initialFitDone.current) {
      initialFitDone.current = true;
      if (!savedViewport?.zoom) {
        fitting.schedule(() => reactFlow.fitView({ padding: 0.15, duration: 400 }), 50);
      }
    }
  }, [nodesInitialized, savedViewport, reactFlow, fitting]);

  const handleNodeClick = useCallback((_: React.MouseEvent, node: DeviceFlowNode) => {
    onNodeSelect(node.id);
  }, [onNodeSelect]);

  const handlePaneClick = useCallback(() => {
    onNodeSelect(null);
  }, [onNodeSelect]);

  const miniMapNodeColor = useCallback((node: DeviceFlowNode) => {
    return STATUS_COLORS[node.data?.status] || STATUS_COLORS.unknown;
  }, []);

  return (
    <ReactFlow
      ariaLabelConfig={ariaLabels}
      nodes={nodes}
      edges={labelFlowEdges(edges, nodes)}
      onNodesChange={((changes) => {
        // With the mouse or with the arrow keys.
        if (changes.some((c) => c.type === 'position' && c.position)) onMoved();
        onNodesChange(changes);
      }) as OnNodesChange<DeviceFlowNode>}
      onEdgesChange={onEdgesChange as OnEdgesChange<TopologyFlowEdge>}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onNodeClick={handleNodeClick}
      onPaneClick={handlePaneClick}
      // Enter opens a device as a click does (React Flow only selects it); Space selects it, to move with the arrow keys.
      onKeyDown={(e) => {
        const id = e.key === 'Enter' ? (e.target as HTMLElement).closest('.react-flow__node')?.getAttribute('data-id') : null;
        if (id) onNodeSelect(id);
      }}
      // Backspace took the selected device off the map, also with its panel open, and "Save layout" then left it out.
      deleteKeyCode={null}
      // Tab goes from device to device; a link opens nothing, and the panel of a device lists them.
      edgesFocusable={false}
      // Capture the current viewport on every pan/zoom so the parent's
      // Save Layout button can persist what the user actually sees,
      // not a hardcoded ``zoom=1, center=0,0``.
      onMove={(_evt, vp) => {
        onViewportRef.current = vp;
      }}
      onlyRenderVisibleElements={isLarge(graph)}
      fitView={false}
      minZoom={0.1}
      maxZoom={4}
      // Not selectable: a hand over a line promised something that a click does not do.
      defaultEdgeOptions={{ type: 'topology', selectable: false }}
      proOptions={{ hideAttribution: true }}
      className="!bg-background [&_.react-flow__edge-interaction]:!stroke-transparent [&_.react-flow__selection]:!bg-primary/10 [&_.react-flow__selection]:!border-primary/40"
      colorMode={colorMode}
    >
      <Background
        variant={BackgroundVariant.Dots}
        gap={20}
        size={1}
        className="!bg-background"
        color="hsl(var(--muted-foreground) / 0.15)"
      />
      <Controls
        showInteractive={false}
        className="!bg-background !border-border !shadow-lg [&>button]:!bg-background [&>button]:!border-border [&>button]:!text-foreground [&>button:hover]:!bg-muted [&>button>svg]:!fill-current"
      />
      <MiniMap
        nodeColor={miniMapNodeColor}
        nodeStrokeWidth={2}
        maskColor="hsl(var(--background) / 0.85)"
        className="!bg-muted/50 !border-border !shadow-lg [&_svg]:!bg-transparent max-sm:hidden"
        pannable
        zoomable
      />

      {/* Legend overlay · beside the zoom controls in the same corner, not over them */}
      <Panel position="bottom-left" className="!m-3 !ml-14">
        <div data-map-legend className="bg-background/90 backdrop-blur-sm border border-border rounded-lg px-3 py-2 text-xs flex flex-wrap items-center gap-x-4 gap-y-1 shadow-sm">
          {Object.entries(STATUS_COLORS).map(([status, color]) => (
            <span key={status} className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ backgroundColor: color }} />
              {t(`TopologyPage.status.${status}`)}
            </span>
          ))}
          <Separator orientation="vertical" className="h-4" />
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <span className="w-4 h-[3px] rounded bg-muted-foreground" /> 10G+
          </span>
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <span className="w-4 h-[2px] rounded bg-muted-foreground" /> 1G
          </span>
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <span className="w-4 h-[1.5px] rounded bg-muted-foreground" /> {t('TopologyPage.legend.otherSpeed')}
          </span>
        </div>
      </Panel>
    </ReactFlow>
  );
}


/* ═══════════════════════════════════════════════════════════════════════════
   Device Detail Panel
   ═══════════════════════════════════════════════════════════════════════════ */

export function DeviceDetailPanel({
  node,
  graph,
  onSelectNode,
}: {
  node: APITopologyNode;
  graph: TopologyGraph;
  onSelectNode: (id: string) => void;
}) {
  const { t } = useTranslation('enterprise');
  const { toast } = useToast();
  const confirm = useConfirm();
  const meta = DEVICE_TYPE_META[node.device_type] || DEVICE_TYPE_META.other;
  const Icon = meta.icon;
  const statusColor = STATUS_COLORS[node.status] || STATUS_COLORS.unknown;
  // The server's own rule for a reboot (devices.py), at the site of the device: a firewall asks an administrator.
  const mayWriteAt = useMayWriteAt();
  const restart = restartPermission(node);
  const mayReboot = mayWriteAt(restart.permission, node.site_id, restart.need);

  // Reboot used to fire on a single click with no error surface, silent
  // failures + no recovery. Now: typed confirm + toast on success/error.
  const rebootMutation = useMutation({
    mutationFn: () => deviceControlApi.reboot(node.id),
    onSuccess: () => toast({
      title: t('TopologyPage.toast.rebootDispatched.title'),
      description: t('TopologyPage.toast.rebootDispatched.description', { label: node.label }),
    }),
    onError: (err) => toast({
      variant: 'destructive',
      title: t('TopologyPage.toast.rebootFailed.title'),
      description: getApiErrorMessage(err, t('TopologyPage.toast.unknownError')),
    }),
  });

  // Find connected devices
  const connections = useMemo(() => {
    return graph.edges
      .filter((e) => e.source_id === node.id || e.target_id === node.id)
      .map((e) => {
        const peerId = e.source_id === node.id ? e.target_id : e.source_id;
        const peerNode = graph.nodes.find((n) => n.id === peerId);
        const localPort = e.source_id === node.id ? e.source_port : e.target_port;
        const remotePort = e.source_id === node.id ? e.target_port : e.source_port;
        return { edge: e, peerId, peerNode, localPort, remotePort };
      });
  }, [graph, node.id]);

  return (
    <ScrollArea className="h-full">
      <div className="space-y-6 p-1">
        {/* Header */}
        <div className="flex items-center gap-3">
          <div className={cn('flex items-center justify-center w-12 h-12 rounded-xl bg-muted')}>
            <Icon className={cn('h-6 w-6', meta.color)} />
          </div>
          <div className="min-w-0 flex-1">
            <p title={node.label} className="font-semibold text-lg truncate">{node.label}</p>
            <div className="flex items-center gap-2">
              <span className="text-sm text-muted-foreground">{t(`TopologyPage.deviceTypes.${meta.labelKey}`)}</span>
              <Badge
                variant="outline"
                className="gap-1"
                style={{ borderColor: statusColor + '40', color: statusColor }}
              >
                <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: statusColor }} />
                {statusText(t, node.status)}
              </Badge>
            </div>
          </div>
        </div>

        <Separator />

        {/* Info grid */}
        <div className="grid grid-cols-2 gap-3 text-sm">
          {node.ip_address && (
            <div>
              <p className="text-[11px] text-muted-foreground">{t('TopologyPage.detail.ipAddress')}</p>
              <p className="font-mono">{node.ip_address}</p>
            </div>
          )}
          {node.mac_address && (
            <div>
              <p className="text-[11px] text-muted-foreground">{t('TopologyPage.detail.macAddress')}</p>
              <p className="font-mono uppercase text-xs">{node.mac_address}</p>
            </div>
          )}
          {node.model && (
            <div>
              <p className="text-[11px] text-muted-foreground">{t('TopologyPage.detail.model')}</p>
              <p>{node.model}</p>
            </div>
          )}
          {node.layer && (
            <div>
              <p className="text-[11px] text-muted-foreground">{t('TopologyPage.detail.networkLayer')}</p>
              <p>{t(`TopologyPage.layers.${node.layer}`, { defaultValue: humanizeValue(String(node.layer)) })}</p>
            </div>
          )}
          {node.site_name && (
            <div>
              <p className="text-[11px] text-muted-foreground">{t('TopologyPage.detail.site')}</p>
              <p>{node.site_name}</p>
            </div>
          )}
          {node.health_score != null && (
            <div>
              <p className="text-[11px] text-muted-foreground">{t('TopologyPage.detail.healthScore')}</p>
              <div className="flex items-center gap-2 mt-0.5">
                <div className="flex-1 h-1.5 rounded-full bg-muted overflow-hidden">
                  <div
                    className={cn(
                      'h-full rounded-full transition-all',
                      node.health_score >= 80 ? 'bg-success' : node.health_score >= 50 ? 'bg-warning' : 'bg-destructive',
                    )}
                    style={{ width: `${Math.min(node.health_score, 100)}%` }}
                  />
                </div>
                <span className="font-mono text-xs">{formatPercent(node.health_score, 0)}</span>
              </div>
            </div>
          )}
        </div>

        {/* Connected devices */}
        {connections.length > 0 && (
          <>
            <Separator />
            <div>
              <p className="text-sm font-medium mb-2">{t('TopologyPage.detail.connectedDevices', { n: connections.length })}</p>
              <div className="space-y-1">
                {connections.map(({ edge, peerId, peerNode, localPort, remotePort }) => {
                  const peerMeta = DEVICE_TYPE_META[peerNode?.device_type || 'other'] || DEVICE_TYPE_META.other;
                  const PeerIcon = peerMeta.icon;
                  const peerStatus = STATUS_COLORS[peerNode?.status || 'unknown'] || STATUS_COLORS.unknown;
                  return (
                    <button
                      key={edge.id}
                      className="w-full flex items-center gap-2.5 rounded-lg px-2.5 py-2 hover:bg-muted transition-colors text-left"
                      onClick={() => onSelectNode(peerId)}
                    >
                      <div className="relative">
                        <div className="flex items-center justify-center w-8 h-8 rounded-md bg-muted">
                          <PeerIcon className={cn('h-4 w-4', peerMeta.color)} />
                        </div>
                        <span
                          className="absolute -bottom-0.5 -right-0.5 w-2 h-2 rounded-full border border-background"
                          style={{ backgroundColor: peerStatus }}
                        />
                      </div>
                      <div className="flex-1 min-w-0">
                        <p title={peerNode?.label || peerId.slice(0, 8)} className="text-xs font-medium truncate">{peerNode?.label || peerId.slice(0, 8)}</p>
                        {(localPort || remotePort) && (
                          <p className="text-[10px] text-muted-foreground font-mono">
                            {localPort || '?'} → {remotePort || '?'}
                            {edge.speed && ` · ${edge.speed}`}
                          </p>
                        )}
                      </div>
                      <ChevronRight className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                    </button>
                  );
                })}
              </div>
            </div>
          </>
        )}

        <Separator />

        {/* Quick actions */}
        <div className="space-y-2">
          <p className="text-sm font-medium">{t('TopologyPage.detail.quickActions')}</p>
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm"><Link to={`/devices/${node.id}`}>
              <ExternalLink className="h-3.5 w-3.5 mr-1.5" />
              {t('TopologyPage.actions.viewDevice')}
            </Link></Button>
            <Button
              size="sm"
              variant="outline"
              disabled={!mayReboot || !deviceAnswers(node.status) || rebootMutation.isPending}
              onClick={async () => {
                // Confirm, one click was previously a live reboot with no undo.
                const ok = await confirm({
                  title: t('TopologyPage.confirm.reboot', { label: node.label }),
                  description: t('TopologyPage.confirm.rebootDescription'),
                  items: [node.label],
                  confirmLabel: t('TopologyPage.confirm.rebootAction'),
                  destructive: true,
                });
                if (ok) rebootMutation.mutate();
              }}
            >
              <Power className="h-3.5 w-3.5 mr-1.5" />
              {rebootMutation.isPending ? t('TopologyPage.actions.rebooting') : t('TopologyPage.actions.reboot')}
            </Button>
          </div>
          {mayWriteAt('device:reboot', node.site_id) && !mayReboot && (
            <p className="text-xs text-muted-foreground">{t('TopologyPage.actions.restartNeedsAdmin')}</p>
          )}
        </div>
      </div>
    </ScrollArea>
  );
}


/* ═══════════════════════════════════════════════════════════════════════════
   Main Page Component
   ═══════════════════════════════════════════════════════════════════════════ */

export default function TopologyPage() {
  const { t } = useTranslation('enterprise');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const canvasContainerRef = useRef<HTMLDivElement>(null);
  const nodesRef = useRef<DeviceFlowNode[]>([]);
  // The TopologyCanvas (inner component, has ``useReactFlow``) writes the
  // current viewport to this ref whenever the user pans/zooms; the parent's
  // ``handleSaveLayout`` reads it so we persist the real viewport instead of
  // the hardcoded ``zoom: 1, center: 0,0`` that the previous version sent.
  const viewportRef = useRef<{ x: number; y: number; zoom: number }>({ x: 0, y: 0, zoom: 1 });

  const resolvedColorMode = useResolvedColorMode();

  // The server's own rules: a saved layout (topology.py) and, in the panel, a reboot (devices.py).
  const maySaveLayout = useMayWrite('device:write');
  const mayReboot = useMayWrite('device:reboot');

  // Site context · synced with global site selector
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const siteId = selectedSiteId ?? '';
  const siteName = useSiteStore((s) => s.sites.find((site) => site.id === selectedSiteId)?.name);

  // UI state
  const [showHealth, setShowHealth] = useState(true);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  // What the user did to the map of this site: the layout they chose, or '' once they moved a device.
  const [placed, setPlaced] = useState<{ siteId: string; layout: string } | null>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [detailPanelOpen, setDetailPanelOpen] = useState(false);

  // Data queries
  const graphQuery = useQuery({
    queryKey: ['topology-graph', siteId, showHealth],
    queryFn: () => topologyApi.getGraph({ site_id: siteId || undefined, include_health: showHealth }),
    refetchInterval: 30000,
    // The health switch asks for another answer of the same site: keep the map up, and the positions with it.
    placeholderData: (previous, query) => (query?.queryKey[1] === siteId ? previous : undefined),
  });

  const layoutQuery = useQuery({
    queryKey: ['topology-layout', siteId],
    queryFn: () => topologyApi.getLayout(siteId),
    enabled: !!siteId,
  });

  // Save/auto-layout require a real site UUID, backend route is
  // ``/topology/layout/{site_id}``. The previous ``siteId || '_default'``
  // fallback sent the literal string ``_default`` as a UUID path param
  // and 4xx-d silently. We now refuse to dispatch without a site (see
  // ``handleSaveLayout`` + the algorithm-change handler) and surface a
  // toast on the rare cases something does fail.
  const saveLayoutMutation = useMutation({
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    mutationFn: (payload: { positions: Record<string, any>; zoom: number; center_x: number; center_y: number }) => {
      if (!siteId) throw new Error('No site selected, cannot save layout');
      return topologyApi.saveLayout(siteId, payload);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['topology-layout'] });
      toast({ title: t('TopologyPage.toast.layoutSaved') });
    },
    onError: (err) => toast({
      variant: 'destructive',
      title: t('TopologyPage.toast.saveLayoutFailed.title'),
      description: getApiErrorMessage(err, t('TopologyPage.toast.unknownError')),
    }),
  });

  const autoLayoutMutation = useMutation({
    // The site travels with the request: the user can be at another one when the answer comes.
    mutationFn: ({ site, algorithm }: { site: string; algorithm: string }) => topologyApi.autoLayout(site, algorithm),
    onSuccess: (resp, { site, algorithm }) => {
      setPlaced({ siteId: site, layout: algorithm });
      // The server returns a full graph with freshly-computed x/y for the
      // chosen algorithm. Write it straight into the active graph cache so
      // the canvas re-renders with those positions. Invalidating instead
      // would refetch ``/topology/graph`` (the default ``auto`` layout) and
      // silently discard the algorithm-specific result, the selector would
      // be a visual no-op. Auto-layout doesn't persist to the saved-layout
      // table, so there's nothing else to invalidate.
      queryClient.setQueryData(['topology-graph', site, showHealth], {
        ...resp,
        data: { ...resp.data, layout_run: Date.now() },
      });
    },
    onError: (err) => toast({
      variant: 'destructive',
      title: t('TopologyPage.toast.autoLayoutFailed.title'),
      description: getApiErrorMessage(err, t('TopologyPage.toast.unknownError')),
    }),
  });

  const graph: PlacedGraph | null = graphQuery.data?.data || null;
  // How many devices the search highlights (the rest are dimmed), for the screen-reader count.
  const searchMatchCount = useMemo(() => {
    const q = searchQuery.toLowerCase().trim();
    const nodes = graph?.nodes ?? [];
    return q ? nodes.filter((n) => nodeMatchesSearch(n, q)).length : nodes.length;
  }, [graph, searchQuery]);
  const savedLayout = layoutQuery.data?.data;

  const savedPositions = useMemo(() => savedLayout?.positions || null, [savedLayout]);
  const savedViewport = useMemo(() => {
    if (!savedLayout?.zoom) return null;
    return { x: savedLayout.center_x, y: savedLayout.center_y, zoom: savedLayout.zoom };
  }, [savedLayout]);

  // The picker names what the map shows. It said "Auto layout" over a saved one, and there choosing "Auto layout" did
  // nothing, because it was chosen already. The same after moving a device, and after a layout that failed.
  const shownLayout = autoLayoutMutation.isPending
    ? autoLayoutMutation.variables.algorithm
    : placed?.siteId === siteId
      ? placed.layout
      : savedPositions && Object.keys(savedPositions).length > 0 ? '' : 'auto';
  const handleMoved = useCallback(
    () => setPlaced((was) => (was?.siteId === siteId && was.layout === '' ? was : { siteId, layout: '' })),
    [siteId],
  );

  // A chosen layout that was not saved ends with the visit, like a moved device. Kept, it hid the saved layout.
  useEffect(() => () => {
    setPlaced(null);
    queryClient.removeQueries({
      queryKey: ['topology-graph', siteId],
      predicate: (q) => (q.state.data as { data?: PlacedGraph } | undefined)?.data?.layout_run !== undefined,
    });
  }, [queryClient, siteId]);

  // Node select handler
  const handleNodeSelect = useCallback((id: string | null) => {
    // In full screen only the map shows: the panel opened behind it.
    if (id && document.fullscreenElement) void document.exitFullscreen().catch(() => {});
    setSelectedNodeId(id);
    setDetailPanelOpen(!!id);
  }, []);

  // Save layout handler (reads positions from nodesRef + viewport from viewportRef).
  const handleSaveLayout = useCallback(() => {
    if (!siteId) {
      toast({
        variant: 'destructive',
        title: t('TopologyPage.toast.noSiteSelected.title'),
        description: t('TopologyPage.toast.noSiteSelected.description'),
      });
      return;
    }
    const rfNodes = nodesRef.current;
    const positions: Record<string, { x: number; y: number; pinned: boolean }> = {};
    for (const node of rfNodes) {
      positions[node.id] = {
        x: node.position.x,
        y: node.position.y,
        pinned: true,
      };
    }
    const vp = viewportRef.current;
    saveLayoutMutation.mutate({
      positions,
      zoom: vp.zoom,
      center_x: vp.x,
      center_y: vp.y,
    });
  }, [saveLayoutMutation, siteId, toast, t]);

  // Fullscreen toggle
  const toggleFullscreen = useCallback(() => {
    const el = canvasContainerRef.current;
    if (!el) return;
    if (!document.fullscreenElement) {
      el.requestFullscreen().then(() => setIsFullscreen(true)).catch(() => {});
    } else {
      document.exitFullscreen().then(() => setIsFullscreen(false)).catch(() => {});
    }
  }, []);

  useEffect(() => {
    const handler = () => setIsFullscreen(!!document.fullscreenElement);
    document.addEventListener('fullscreenchange', handler);
    return () => document.removeEventListener('fullscreenchange', handler);
  }, []);

  // Export PNG
  const handleExportPng = async () => {
    const el = canvasContainerRef.current?.querySelector('.react-flow') as HTMLElement | null;
    if (!el || !graph) return;
    // Read actual background from CSS variables so export respects light/dark theme
    const rawBg = getComputedStyle(document.documentElement).getPropertyValue('--background').trim();
    const bgColor = rawBg ? `hsl(${rawBg})` : getComputedStyle(document.body).backgroundColor;
    // A large map holds only the devices in view: the picture is of these, and says so.
    const inView = isLarge(graph);
    const name = `topology-${fileNamePart(siteName, 'all-sites')}-${localDate()}`;
    try {
      const file = inView ? await toBlob(el, { backgroundColor: bgColor }) : await mapPicture(el, nodesRef.current, bgColor);
      if (!file) throw new Error('The picture is empty');
      saveFile(`${name}${inView || graph.truncated ? '-part' : ''}.png`, file);
      if (inView) toast({ title: t('TopologyPage.toast.pictureOfView'), description: t('TopologyPage.toast.pictureOfViewHint') });
    } catch {
      toast({ variant: 'destructive', title: t('TopologyPage.toast.exportFailed') });
    }
  };

  // A layout is computed for one site; without one the picker is disabled.
  const handleLayoutChange = (algorithm: string) => {
    if (siteId) autoLayoutMutation.mutate({ site: siteId, algorithm });
  };

  // Selected node info
  const selectedNode = useMemo(
    () => graph?.nodes.find((n) => n.id === selectedNodeId) || null,
    [graph, selectedNodeId],
  );

  return (
    // The map takes what is left of the window. On a phone that was a strip under the numbers, so it has a height of its own.
    <div className="flex flex-col sm:h-[calc(100dvh-5.5rem)]">
      {/* Header */}
      <PageHeader
        icon={Network}
        title={t('TopologyPage.header.title')}
        description={t('TopologyPage.header.description')}
        onRefresh={() => graphQuery.refetch()}
        refreshing={graphQuery.isFetching}
      />

      {!maySaveLayout && !mayReboot && <div className="mt-4"><ViewOnlyNote show /></div>}

      <StaleReadBanner show={graphQuery.isError && !!graph} updatedAt={graphQuery.dataUpdatedAt} onRetry={() => void graphQuery.refetch()} className="mt-4" />

      {/* Stats */}
      {graph?.stats && (
        <div className="mt-4">
          <StatsGrid
            stats={[
              { title: t('TopologyPage.stats.devices'), value: graph.truncated ? `${graph.stats.total_nodes}+` : graph.stats.total_nodes, icon: Server },
              { title: t('TopologyPage.stats.links'), value: graph.stats.total_edges, icon: Network },
              { title: t('TopologyPage.stats.orphans'), value: graph.stats.orphan_count, icon: Activity },
              { title: t('TopologyPage.stats.types'), value: Object.keys(graph.stats.nodes_by_type || {}).length, icon: Layers },
            ]}
          />
          {graph.truncated && (
            <p role="note" className="mt-2 text-sm text-muted-foreground">
              {t('TopologyPage.stats.cut', { max: new Intl.NumberFormat(formatLocale()).format(graph.max_nodes ?? graph.nodes.length) })}
            </p>
          )}
        </div>
      )}

      {/* Toolbar */}
      <Card className="mt-4">
        <CardContent noOffset className="py-3">
          <div className="flex items-center gap-3 flex-wrap">
            {/* Search */}
            <SearchBar
              size="sm"
              className="flex-[1_1_10rem] max-w-[220px]"
              value={searchQuery}
              onChange={setSearchQuery}
              placeholder={t('TopologyPage.toolbar.searchPlaceholder')}
              resultCount={searchMatchCount}
            />

            {/* Layout algorithm */}
            <Select value={shownLayout} onValueChange={handleLayoutChange} disabled={!siteId || autoLayoutMutation.isPending}>
              <SelectTrigger
                aria-label={t('common:filterLabels.layout')}
                title={siteId ? undefined : t('TopologyPage.toolbar.layoutDisabledHint')}
                className="w-auto min-w-[140px] max-w-[280px] h-8 text-xs"
              >
                <SelectValue placeholder={t('TopologyPage.layoutAlgorithm.custom')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">{t('TopologyPage.layoutAlgorithm.auto')}</SelectItem>
                <SelectItem value="hierarchical">{t('TopologyPage.layoutAlgorithm.hierarchical')}</SelectItem>
                <SelectItem value="force_directed">{t('TopologyPage.layoutAlgorithm.forceDirected')}</SelectItem>
              </SelectContent>
            </Select>

            {/* Health overlay */}
            <div className="flex items-center gap-2">
              <Switch aria-label={t('TopologyPage.toolbar.health')} checked={showHealth} onCheckedChange={setShowHealth} className="scale-90" />
              <Label className="text-xs text-muted-foreground">{t('TopologyPage.toolbar.health')}</Label>
            </div>

            <div className="ml-auto flex items-center gap-1.5">
              {/* Export PNG */}
              <TooltipProvider delayDuration={200}>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button aria-label={t('common:exportPng')} variant="outline" size="icon" className="h-8 w-8" onClick={() => void handleExportPng()} disabled={!graph?.nodes.length}>
                      <Download className="h-3.5 w-3.5" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>{t('TopologyPage.toolbar.exportPng')}</TooltipContent>
                </Tooltip>
              </TooltipProvider>

              {/* Fullscreen */}
              <TooltipProvider delayDuration={200}>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button aria-label={isFullscreen ? t('common:exitFullscreen') : t('common:enterFullscreen')} aria-pressed={isFullscreen} variant="outline" size="icon" className="h-8 w-8" onClick={toggleFullscreen}>
                      {isFullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>{isFullscreen ? t('TopologyPage.toolbar.exitFullscreen') : t('TopologyPage.toolbar.fullscreen')}</TooltipContent>
                </Tooltip>
              </TooltipProvider>

              {/* Save Layout, disabled without a site because the backend
                  endpoint is ``/topology/layout/{site_id}`` and there's
                  no org-wide layout target. The previous version silently
                  POSTed the string ``_default`` against a UUID path. */}
              <Button
                variant="outline"
                size="sm"
                className="h-8 text-xs"
                onClick={handleSaveLayout}
                disabled={!maySaveLayout || !siteId || saveLayoutMutation.isPending}
                title={siteId ? undefined : t('TopologyPage.toolbar.saveLayoutDisabledHint')}
              >
                <Save className="h-3.5 w-3.5 mr-1.5" />
                {saveLayoutMutation.isPending ? t('TopologyPage.actions.saving') : t('TopologyPage.actions.saveLayout')}
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Canvas */}
      <div ref={canvasContainerRef} className="mt-4 h-[65dvh] shrink-0 overflow-hidden rounded-lg border border-border bg-background sm:h-auto sm:min-h-[20rem] sm:flex-1">
        {graphQuery.isLoading ? (
          <div className="flex items-center justify-center h-full">
            <div className="text-center">
              <RefreshCw className="h-8 w-8 text-muted-foreground animate-spin mx-auto mb-3" />
              <p className="text-sm text-muted-foreground">{t('TopologyPage.loading')}</p>
            </div>
          </div>
        ) : !graph && graphQuery.isError ? (
          <div className="flex items-center justify-center h-full">
            <ErrorState error={graphQuery.error} onRetry={() => void graphQuery.refetch()} />
          </div>
        ) : !graph || graph.nodes.length === 0 ? (
          <div className="flex items-center justify-center h-full">
            <div className="text-center">
              <Network className="h-12 w-12 text-muted-foreground/30 mx-auto mb-3" />
              <h3 className="font-medium text-lg">{t('TopologyPage.empty.title')}</h3>
              <p className="text-sm text-muted-foreground mt-1 max-w-[300px]">
                {t('TopologyPage.empty.description')}
              </p>
            </div>
          </div>
        ) : (
          // Each site has a map of its own: a device kept its place from "All sites" on the map of its site.
          <ReactFlowProvider key={siteId || 'all'}>
            <TopologyCanvas
              graph={graph}
              savedPositions={savedPositions}
              savedViewport={savedViewport}
              showHealth={showHealth}
              searchQuery={searchQuery}
              selectedNodeId={selectedNodeId}
              onNodeSelect={handleNodeSelect}
              onNodesRef={nodesRef}
              onViewportRef={viewportRef}
              onMoved={handleMoved}
              colorMode={resolvedColorMode}
            />
          </ReactFlowProvider>
        )}
      </div>

      {/* Detail Panel */}
      <Sheet open={detailPanelOpen} onOpenChange={(open) => {
        setDetailPanelOpen(open);
        if (!open) setSelectedNodeId(null);
      }}>
        <SheetContent side="right" className="w-[380px] sm:w-[420px] p-4">
          <SheetHeader className="sr-only">
            <SheetTitle>{t('TopologyPage.detail.sheetTitle')}</SheetTitle>
            <SheetDescription>{t('TopologyPage.detail.sheetDescription')}</SheetDescription>
          </SheetHeader>
          {selectedNode && graph && (
            <DeviceDetailPanel
              node={selectedNode}
              graph={graph}
              onSelectNode={(id) => {
                setSelectedNodeId(id);
              }}
            />
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
