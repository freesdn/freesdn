// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Whole-number fields: clearing one to type a new number no longer snaps it back to a default, a value out of
 * range says so and never reaches the form, nor does what was typed on the way to it: 70000 as a port left 7000 in
 * the form, which Save then sent.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { useState } from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { IntegerInput, integerProblem } from '../integer-input';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string, o?: Record<string, unknown>) => `${key}:${String(o?.min)}-${String(o?.max)}` }),
}));

function Port({ onSubmit }: { onSubmit: (port: number) => void }) {
  const [port, setPort] = useState(51820);
  return (
    <form noValidate onSubmit={(e) => { e.preventDefault(); onSubmit(port); }}>
      <IntegerInput aria-label="Listen port" min={1} max={65535} value={port} onValueChange={setPort} />
      <output>{port}</output>
    </form>
  );
}

describe('IntegerInput', () => {
  it('keeps a cleared field empty while a new number is typed', async () => {
    const user = userEvent.setup();
    render(<Port onSubmit={() => {}} />);
    const field = screen.getByRole('spinbutton', { name: 'Listen port' });
    await user.clear(field);
    expect(field).toHaveValue(null);
    await user.type(field, '51821');
    expect(field).toHaveValue(51821);
    expect(screen.getByRole('status')).toHaveTextContent('51821');
  });

  it('says when a number is out of range, keeps it from the form, and restores what was there on leaving', async () => {
    const user = userEvent.setup();
    const submit = vi.fn();
    render(<Port onSubmit={submit} />);
    const field = screen.getByRole('spinbutton', { name: 'Listen port' });
    await user.clear(field);
    await user.type(field, '70000');
    expect(field).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText('IntegerInput.range:1-65535')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/^51820$/);
    await user.keyboard('{Enter}');
    expect(submit).not.toHaveBeenCalled();
    fireEvent.blur(field);
    expect(field).toHaveValue(51820);
    expect(screen.queryByText('IntegerInput.range:1-65535')).not.toBeInTheDocument();
  });

  it('a click on Save sends nothing while the number is wrong, and keeps what was typed', async () => {
    const user = userEvent.setup();
    const submit = vi.fn();
    function Dialog() {
      const [port, setPort] = useState(443);
      return (
        <form noValidate onSubmit={(e) => { e.preventDefault(); submit(port); }}>
          <IntegerInput aria-label="Port" min={1} max={65535} value={port} onValueChange={setPort} />
          <button type="submit">Save</button>
        </form>
      );
    }
    render(<Dialog />);
    const field = screen.getByRole('spinbutton', { name: 'Port' });
    await user.clear(field);
    await user.type(field, '70000');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(submit).not.toHaveBeenCalled();
    expect(field).toHaveValue(70000);
    expect(field).toHaveFocus();
    expect(screen.getByText('IntegerInput.range:1-65535')).toBeInTheDocument();
    await user.type(field, '{Backspace}');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(submit).toHaveBeenCalledExactlyOnceWith(7000);
  });

  it('a field that was not set does not become what was typed on the way to a wrong number', async () => {
    const user = userEvent.setup();
    const seen: (number | null)[] = [];
    function Vlan({ clearable }: { clearable: boolean }) {
      const [vlan, setVlan] = useState<number | null>(null);
      const set = (n: number | null) => { seen.push(n); setVlan(n); };
      return <IntegerInput aria-label="VLAN" min={1} max={4094} value={vlan} onValueChange={set} onClear={clearable ? () => set(null) : undefined} />;
    }
    const { unmount } = render(<Vlan clearable />);
    await user.type(screen.getByRole('spinbutton', { name: 'VLAN' }), '5000');
    expect(screen.getByRole('spinbutton', { name: 'VLAN' })).toHaveValue(5000);
    expect(seen).toEqual([5, 50, 500, null]);
    await user.tab();
    expect(screen.getByRole('spinbutton', { name: 'VLAN' })).toHaveValue(null);
    unmount();
    // With no way to say "not set", the wrong text and its message stay.
    render(<Vlan clearable={false} />);
    await user.type(screen.getByRole('spinbutton', { name: 'VLAN' }), '5000');
    await user.tab();
    expect(screen.getByRole('spinbutton', { name: 'VLAN' })).toHaveValue(5000);
    expect(screen.getByText('IntegerInput.range:1-4094')).toBeInTheDocument();
  });

  it('shows a value set from outside, also after one of its own', async () => {
    const user = userEvent.setup();
    function Reset() {
      const [n, setN] = useState(30);
      return <><IntegerInput aria-label="Minutes" min={1} max={60} value={n} onValueChange={setN} /><button type="button" onClick={() => setN(15)}>Reset</button></>;
    }
    render(<Reset />);
    const field = screen.getByRole('spinbutton', { name: 'Minutes' });
    await user.clear(field);
    await user.type(field, '15');
    await user.type(field, '0');
    await user.click(screen.getByRole('button', { name: 'Reset' }));
    expect(field).toHaveValue(15);
    await user.clear(field);
    await user.type(field, '40');
    await user.click(screen.getByRole('button', { name: 'Reset' }));
    expect(field).toHaveValue(15);
  });

  it('takes an empty field as a value when the field may be left unset (onClear)', async () => {
    const user = userEvent.setup();
    function WebPort() {
      const [port, setPort] = useState<number | null>(8080);
      return (
        <>
          <IntegerInput aria-label="Web port" min={1} max={65535} value={port} onValueChange={setPort} onClear={() => setPort(null)} />
          <output>{port === null ? 'unset' : port}</output>
        </>
      );
    }
    render(<WebPort />);
    const field = screen.getByRole('spinbutton', { name: 'Web port' });
    await user.clear(field);
    expect(screen.getByRole('status')).toHaveTextContent('unset');
    expect(field).not.toHaveAttribute('aria-invalid');
    fireEvent.blur(field);
    expect(field).toHaveValue(null);
    await user.type(field, '8443');
    expect(screen.getByRole('status')).toHaveTextContent('8443');
  });

  it('classifies text', () => {
    expect(integerProblem('', 1, 10)).toBe('range');
    expect(integerProblem('1.5', 1)).toBe('min');
    expect(integerProblem('0', 1)).toBe('min');
    expect(integerProblem('11', undefined, 10)).toBe('max');
    expect(integerProblem('abc')).toBe('whole');
    expect(integerProblem('7', 1, 10)).toBeNull();
  });

  it('takes a decimal where the field asks for one, and every step of typing "0.5"', async () => {
    expect(integerProblem('0.75', 0, 1, true)).toBeNull();
    expect(integerProblem('0.', 0, 1, true)).toBeNull();
    expect(integerProblem('1.5', 0, 1, true)).toBe('decimalRange');
    expect(integerProblem('', 0, 1, true)).toBe('decimalRange');
    const user = userEvent.setup();
    const seen: number[] = [];
    function Confidence() {
      const [v, setV] = useState(0.7);
      return <IntegerInput aria-label="Minimum confidence" decimal min={0} max={1} value={v} onValueChange={(n) => { seen.push(n); setV(n); }} />;
    }
    render(<Confidence />);
    const field = screen.getByRole('spinbutton', { name: 'Minimum confidence' });
    await user.clear(field);
    await user.type(field, '0.5');
    expect(field).toHaveValue(0.5);
    expect(seen[seen.length - 1]).toBe(0.5);
    expect(seen).not.toContain(0.7);
  });
});

const SRC = join(__dirname, '..', '..', '..');
const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
    return /\.tsx$/.test(e.name) ? [p] : [];
  });

describe('number fields ratchet', () => {
  it('no number Input parses its text on every key (use IntegerInput)', () => {
    const bad: string[] = [];
    for (const f of files(SRC)) {
      if (f.endsWith('integer-input.tsx')) continue;
      const s = readFileSync(f, 'utf8');
      // `parseInt(text) || 30` snapped a cleared field back to 30; `Number('')` turned it into 0.
      for (const m of s.matchAll(/<(?:Input|input)\b[^<]*?\/>/g)) {
        const el = m[0];
        if (!/type="number"/.test(el)) continue;
        if (/parse(?:Int|Float)\(e\.target\.value[^)]*\) \|\| \d/.test(el) || (/Number\(e\.target\.value\)/.test(el) && !/=== ''/.test(el))) {
          bad.push(`${relative(SRC, f)}: ${el.slice(0, 80)}`);
        }
      }
    }
    expect(bad).toEqual([]);
  });
});
