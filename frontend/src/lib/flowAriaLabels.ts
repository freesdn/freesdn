// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import i18next from 'i18next';
import type { AriaLabelConfig, Edge, Node } from '@xyflow/react';

/**
 * React Flow's own control and screen-reader strings ("Zoom In", "Fit View", "Press enter or space to select a
 * node...") in the app language. Pass the result to every <ReactFlow ariaLabelConfig={...}>.
 */
export function useFlowAriaLabels(): Partial<AriaLabelConfig> {
  const { t } = useTranslation('common');
  return useMemo(
    () => ({
      'node.a11yDescription.default': t('FlowLabels.nodeDescription'),
      'node.a11yDescription.keyboardDisabled': t('FlowLabels.nodeDescriptionKeyboard'),
      'node.a11yDescription.ariaLiveMessage': ({ x, y }: { direction: string; x: number; y: number }) =>
        t('FlowLabels.nodeMoved', { x, y }),
      'edge.a11yDescription.default': t('FlowLabels.edgeDescription'),
      'controls.ariaLabel': t('FlowLabels.controls'),
      'controls.zoomIn.ariaLabel': t('FlowLabels.zoomIn'),
      'controls.zoomOut.ariaLabel': t('FlowLabels.zoomOut'),
      'controls.fitView.ariaLabel': t('FlowLabels.fitView'),
      'controls.interactive.ariaLabel': t('FlowLabels.interactive'),
      'minimap.ariaLabel': t('FlowLabels.minimap'),
      'handle.ariaLabel': t('FlowLabels.handle'),
    }),
    [t],
  );
}

/** A node's visible name: its `data.label` (first line), else its id. */
function defaultNodeName(n: Node): string | undefined {
  const label = (n.data as { label?: unknown } | undefined)?.label;
  return typeof label === 'string' && label.trim() ? label.split('\n')[0].trim() : undefined;
}

/**
 * Give every edge a screen-reader name from its end nodes ("Link from HQ to Branch"). React Flow's own default is
 * "Edge from <id> to <id>": English, and raw UUIDs on most graphs. Edges that already have an `ariaLabel` keep it.
 */
export function labelFlowEdges<E extends Edge, N extends Node>(
  edges: E[],
  nodes: N[],
  nameOf: (n: N) => string | undefined = defaultNodeName,
): E[] {
  const names = new Map(nodes.map((n) => [n.id, nameOf(n) ?? n.id]));
  return edges.map((e) =>
    e.ariaLabel
      ? e
      : {
          ...e,
          ariaLabel: i18next.t('common:FlowLabels.edgeLabel', {
            from: names.get(e.source) ?? e.source,
            to: names.get(e.target) ?? e.target,
          }),
        },
  );
}
