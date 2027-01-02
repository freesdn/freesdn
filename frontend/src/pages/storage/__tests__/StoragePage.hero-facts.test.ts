// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Storage summary card's facts (model, memory, uptime, time zone). Until 2026-12-08 they sat in four equal
 * columns that could not shrink (`lg:shrink-0`) inside a card that clips (`overflow-hidden`), so at 1440 wide the
 * time zone showed as "America/New_Y" with no ellipsis and no way to read the rest. Checked in Edge at 1024, 1280,
 * 1440 and 1920: the facts sit beside the name from 1400 px, below it otherwise, in columns sized to their values,
 * and a value that still cannot fit ends in an ellipsis with the whole value as its tooltip. A phone has no tooltip:
 * there the value takes a second line, after the slash of a time zone and not inside the city.
 */
import { expect, it } from 'vitest';
import page from '../StoragePage.tsx?raw';

it('the summary facts can shrink, and a cut value says so', () => {
  expect(page).not.toContain('lg:shrink-0');
  expect(page).toContain('grid min-w-0 grid-cols-2');
  expect(page).toContain('sm:grid-cols-[repeat(4,minmax(0,auto))]');
  expect(page).toContain('min-[87.5rem]:flex-row');
  const fact = page.slice(page.indexOf('function Fact('), page.indexOf('function Section('));
  expect(fact).toContain('<div className="flex min-w-0 items-start gap-2.5">');
  expect(fact).toContain('<div className="text-sm font-medium truncate max-sm:whitespace-normal max-sm:break-words" title={value}>');
  expect(fact).toContain("value.split('/')");
});
