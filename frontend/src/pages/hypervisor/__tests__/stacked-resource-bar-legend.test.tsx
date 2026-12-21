// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The node card's "Memory by guest" bar colours its segments by tone (VMs info, containers primary). Its legend dots
 * read `color` only, so with a tone every dot was blank and the legend could not be matched to the bar.
 */
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { StackedResourceBar } from '../components/StackedResourceBar';

it('colours each legend dot as its segment in the bar', () => {
  const { container } = render(
    <StackedResourceBar
      segments={[
        { label: 'web', value: 2 * 1024 ** 3, tone: 'info' },
        { label: 'db', value: 1024 ** 3, tone: 'primary' },
      ]}
      total={8 * 1024 ** 3}
      label="Memory by guest"
    />,
  );
  const bars = Array.from(container.querySelectorAll<HTMLElement>('[title]'));
  expect(bars).toHaveLength(2);
  for (const [i, name] of ['web', 'db'].entries()) {
    const dot = screen.getByText(name).querySelector<HTMLElement>('span.rounded-full');
    expect(dot).not.toBeNull();
    expect(dot!.style.backgroundColor).not.toBe('');
    expect(dot!.style.backgroundColor).toBe(bars[i].style.backgroundColor);
  }
});
