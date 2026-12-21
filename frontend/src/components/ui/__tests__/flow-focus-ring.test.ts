// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Graph nodes and edges (fabric flow editor, topology maps) take keyboard focus, but React Flow's stylesheet sets
 * outline: none on `.react-flow__node.selectable:focus-visible` and loads after index.css, so focus was invisible
 * (keyboard pass of 2026-12-19, fabric Create connection and Edit). Measured in Edge by `ui-sweep-a11y.mjs a11y`;
 * jsdom draws nothing, so this keeps the rules that win: one class more than React Flow's, and !important on the
 * edge stroke, which is an inline style.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const css = readFileSync(join(__dirname, '..', '..', '..', 'index.css'), 'utf8').replace(/\r\n/g, '\n');

it('a focused selectable node shows the ring', () => {
  expect(css).toMatch(/\.react-flow \.react-flow__node\.selectable:focus-visible \{\n\s*outline: 2px solid hsl\(var\(--ring\)\);/);
});

it('a focused selectable edge takes the ring colour over its inline stroke', () => {
  expect(css).toMatch(/\.react-flow \.react-flow__edge\.selectable:focus-visible \.react-flow__edge-path \{\n\s*stroke: hsl\(var\(--ring\)\) !important;/);
});
