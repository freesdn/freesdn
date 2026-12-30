// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { Slider } from '../slider';

describe('Slider', () => {
  it('looks like one that is off when it is off', () => {
    const { container } = render(<Slider aria-label="Sensitivity" value={[40]} max={100} disabled />);
    const root = container.firstElementChild!;
    // Radix sets data-disabled and no `disabled` attribute, so only the data variant can match.
    expect(root).toHaveAttribute('data-disabled');
    expect(root).toHaveClass('data-[disabled]:opacity-50');
    expect(screen.getByRole('slider', { name: 'Sensitivity' })).toHaveAttribute('data-disabled');
  });
});
