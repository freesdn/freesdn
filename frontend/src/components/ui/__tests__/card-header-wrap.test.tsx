// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { render } from '@testing-library/react';
import { compile } from 'tailwindcss';
import { expect, it } from 'vitest';
import { CardHeader } from '../card';

/** On a phone only a header laid out as a row wraps. A wrapping column stood in 48 pixels of empty room. */
it('a header laid out as a column does not wrap', async () => {
  const { container } = render(<CardHeader>Shaper pipes</CardHeader>);
  const wraps = [...container.firstElementChild!.classList].filter((c) => c.includes('flex-wrap'));
  expect(wraps).toHaveLength(1);
  const css = (await compile('@theme { --breakpoint-sm: 40rem; } @tailwind utilities;')).build(wraps);
  expect(css).toMatch(/\.flex-row \{\s*flex-wrap: wrap/);
});
