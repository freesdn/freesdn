// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { getNodesBounds, type Node } from '@xyflow/react';
import { toCanvas } from 'html-to-image';

const MARGIN = 48;
/** A canvas with longer sides stays empty in some browsers. */
const MAX_SIDE = 8000;

/**
 * The whole map at the size it is drawn in, with the legend below it. The picture was one of the screen: names too small
 * to read once the map was fitted to the window, and devices outside of the view missing without a word.
 */
export async function mapPicture(flow: HTMLElement, nodes: Node[], backgroundColor: string): Promise<Blob> {
  const at = getNodesBounds(nodes);
  const zoom = Math.min(1, (MAX_SIDE - 2 * MARGIN) / Math.max(at.width, at.height, 1));
  const [width, height] = [at.width, at.height].map((side) => Math.ceil(side * zoom) + 2 * MARGIN);
  const plain = { backgroundColor, pixelRatio: 1 };
  const map = await toCanvas(flow.querySelector<HTMLElement>('.react-flow__viewport')!, {
    ...plain, width, height,
    style: { width: `${width}px`, height: `${height}px`, transform: `translate(${MARGIN - at.x * zoom}px, ${MARGIN - at.y * zoom}px) scale(${zoom})` },
  });
  const legend = await toCanvas(flow.querySelector<HTMLElement>('[data-map-legend]')!, plain);

  const sheet = document.createElement('canvas');
  sheet.width = Math.max(width, legend.width + 2 * MARGIN);
  sheet.height = height + legend.height + MARGIN;
  const draw = sheet.getContext('2d')!;
  draw.fillStyle = backgroundColor;
  draw.fillRect(0, 0, sheet.width, sheet.height);
  draw.drawImage(map, 0, 0);
  draw.drawImage(legend, MARGIN, height);
  return new Promise((resolve, reject) => {
    sheet.toBlob((file) => (file ? resolve(file) : reject(new Error('The picture is empty'))), 'image/png');
  });
}
