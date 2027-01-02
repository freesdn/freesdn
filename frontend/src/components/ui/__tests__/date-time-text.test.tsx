// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { render } from '@testing-library/react';
import { expect, it } from 'vitest';
import { DateTimeText } from '../date-time-text';

// As one text it broke before "AM", and kept on one line it pushed the next columns out of view.
it('may stand on two lines, and breaks between the date and the time only', () => {
  const { container } = render(<DateTimeText value={new Date(2026, 11, 30, 9, 53, 0)} className="text-xs" />);
  expect(container).toHaveTextContent('Dec 30, 2026 9:53:00 AM');
  const parts = [...container.querySelectorAll('.whitespace-nowrap')].map((e) => e.textContent);
  expect(parts).toEqual(['Dec 30, 2026', '9:53:00 AM']);
});
