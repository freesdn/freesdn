// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * On a phone the dot of a region's point is 7 pixels wide, so a finger beside it added a point to the region instead
 * of taking the one it was meant for. Each point has a ring for the finger (shown to touch only, by its class).
 */
import { fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { RegionEditor } from '../RegionEditor';

it('a finger beside a point takes that point and adds none', () => {
  const onChange = vi.fn();
  const points = [{ x: 1000, y: 1000 }, { x: 8000, y: 1000 }, { x: 8000, y: 8000 }];
  const { container } = renderWithProviders(<RegionEditor imageUrl="" mode="polygon" points={points} onChange={onChange} />);
  const rings = container.querySelectorAll('circle[stroke="transparent"].pointer-coarse\\:block');
  expect(rings).toHaveLength(3);
  fireEvent.pointerDown(rings[1]);
  expect(onChange).not.toHaveBeenCalled();
  fireEvent.pointerUp(rings[1]);
  fireEvent.click(screen.getByRole('button', { name: /Remove point/ }));
  expect(onChange).toHaveBeenCalledWith([points[0], points[2]]);
});
