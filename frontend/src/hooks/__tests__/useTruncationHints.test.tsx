// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { hintTruncatedText } from '../useTruncationHints';

const ELLIPSIS = { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } as const;

/** jsdom has no layout: give the element the widths a browser would. */
function widths(el: HTMLElement, scroll: number, client: number) {
  Object.defineProperty(el, 'scrollWidth', { configurable: true, value: scroll });
  Object.defineProperty(el, 'clientWidth', { configurable: true, value: client });
}

afterEach(() => document.body.replaceChildren());

describe('hintTruncatedText', () => {
  it('gives clipped text its full value on hover', () => {
    render(<span style={ELLIPSIS}>HQ-IDF3-SW-02 core uplink</span>);
    const el = screen.getByText('HQ-IDF3-SW-02 core uplink');
    widths(el, 220, 90);
    hintTruncatedText(el);
    expect(el.title).toBe('HQ-IDF3-SW-02 core uplink');
  });

  it('finds the clipped text from a child the pointer is on', () => {
    render(
      <span style={ELLIPSIS} data-testid="clip">
        <b>hq-core-sw-01</b> linkDown: ifIndex 8
      </span>,
    );
    const clip = screen.getByTestId('clip');
    widths(clip, 300, 120);
    hintTruncatedText(screen.getByText('hq-core-sw-01'));
    expect(clip.title).toBe('hq-core-sw-01 linkDown: ifIndex 8');
  });

  it('leaves text that fits, and text with its own hint, alone', () => {
    render(
      <>
        <span style={ELLIPSIS}>fits</span>
        <span style={ELLIPSIS} title="Front Door Camera (HQ)">
          Front Door Camera
        </span>
      </>,
    );
    const fits = screen.getByText('fits');
    widths(fits, 40, 40);
    hintTruncatedText(fits);
    expect(fits.hasAttribute('title')).toBe(false);

    const own = screen.getByText('Front Door Camera');
    widths(own, 200, 80);
    hintTruncatedText(own);
    expect(own.title).toBe('Front Door Camera (HQ)');
  });

  it('drops its hint once the text fits again', () => {
    render(<span style={ELLIPSIS}>DEMO-NVR-HQ-7716-0001</span>);
    const el = screen.getByText('DEMO-NVR-HQ-7716-0001');
    widths(el, 200, 80);
    hintTruncatedText(el);
    expect(el.title).toBe('DEMO-NVR-HQ-7716-0001');
    widths(el, 200, 200);
    hintTruncatedText(el);
    expect(el.hasAttribute('title')).toBe(false);
  });
});
