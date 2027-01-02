import { describe, expect, it, vi } from 'vitest';
import type { KeyboardEvent } from 'react';
import { pressable } from '../pressable';

function key(k: string, sameTarget = true) {
  const el = {};
  return {
    key: k,
    target: el,
    currentTarget: sameTarget ? el : {},
    preventDefault: vi.fn(),
  } as unknown as KeyboardEvent<HTMLElement>;
}

describe('pressable', () => {
  it('gives nothing when there is no action', () => {
    expect(pressable(undefined)).toEqual({});
  });

  it('says whether the part it opens is open, and nothing where it opens none', () => {
    expect(pressable(vi.fn(), { expanded: false })).toMatchObject({ 'aria-expanded': false });
    expect(pressable(vi.fn())).not.toHaveProperty('aria-expanded');
  });

  it('is a focusable button that Enter and Space activate', () => {
    const fn = vi.fn();
    const p = pressable(fn);
    expect(p.role).toBe('button');
    expect(p.tabIndex).toBe(0);
    p.onKeyDown!(key('Enter'));
    p.onKeyDown!(key(' '));
    p.onKeyDown!(key('a'));
    expect(fn).toHaveBeenCalledTimes(2);
  });

  it('leaves keys on an inner control alone', () => {
    const fn = vi.fn();
    pressable(fn).onKeyDown!(key('Enter', false));
    expect(fn).not.toHaveBeenCalled();
  });

  it('drops the button role for a card that holds other controls', () => {
    const p = pressable(vi.fn(), { role: null, label: 'Lobby' });
    expect(p.role).toBeUndefined();
    expect(p.tabIndex).toBe(0);
    // The browser takes no name from the content of a row or a group: it has to be said.
    expect(p['aria-label']).toBe('Lobby');
    expect(pressable(vi.fn(), { role: 'group', label: 'Lobby' })).toMatchObject({ role: 'group', 'aria-label': 'Lobby' });
  });
});
