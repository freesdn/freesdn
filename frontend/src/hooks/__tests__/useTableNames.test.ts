// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, describe, expect, it } from 'vitest';
import { nameTables } from '../useTableNames';

/**
 * A screen reader's table list read "table, table, table" on 28 pages. A table without a name now takes the
 * heading above it, but never a heading from another card (the firmware upgrade banner above the device table).
 */
afterEach(() => {
  document.body.innerHTML = '';
});

const nameOf = (table: Element | null) => {
  const id = table?.getAttribute('aria-labelledby');
  return id ? document.getElementById(id)?.textContent : null;
};

describe('nameTables', () => {
  it('names a chart that takes the keyboard focus', () => {
    document.body.innerHTML = `<main><h1>Home</h1><div data-slot="card"><h3>Alerts per day</h3>
      <svg id="c" role="application" tabindex="0"></svg></div></main>`;
    nameTables(document.body);
    expect(nameOf(document.getElementById('c'))).toBe('Alerts per day');
  });

  it("names a table after its card's title", () => {
    document.body.innerHTML = `<main><h1>Health</h1>
      <div data-slot="card"><h2>Site Ranking</h2><table id="t"><tr><td>1</td></tr></table></div></main>`;
    nameTables(document.body);
    expect(nameOf(document.getElementById('t'))).toBe('Site Ranking');
  });

  it("skips a heading inside another card and falls back to the page's", () => {
    document.body.innerHTML = `<main><h1>Firmware Management</h1>
      <div data-slot="card"><h2>Firmware Upgrade in Progress</h2></div>
      <div data-slot="card"><table id="t"><tr><td>1</td></tr></table></div></main>`;
    nameTables(document.body);
    expect(nameOf(document.getElementById('t'))).toBe('Firmware Management');
  });

  it('keeps a name the table already has', () => {
    document.body.innerHTML = `<main><h2>Above</h2><table id="t" aria-label="Own name"><tr><td>1</td></tr></table></main>`;
    nameTables(document.body);
    expect(document.getElementById('t')?.getAttribute('aria-labelledby')).toBeNull();
    expect(document.getElementById('t')?.getAttribute('aria-label')).toBe('Own name');
  });

  it('does not take a heading from below the table', () => {
    document.body.innerHTML = `<main><table id="t"><tr><td>1</td></tr></table><h2>Below</h2></main>`;
    nameTables(document.body);
    expect(document.getElementById('t')?.hasAttribute('aria-labelledby')).toBe(false);
  });
});
