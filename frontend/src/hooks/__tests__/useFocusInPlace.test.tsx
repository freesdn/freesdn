// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act, fireEvent, render, screen } from '@testing-library/react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, useLocation, useNavigate } from 'react-router-dom';
import { useFocusInPlace } from '../useFocusInPlace';

/**
 * What the keyboard pressed went away with the press, and the focus was gone: a card that opens a page, a list that
 * becomes a form, a deleted row. It stays at its place now; focus that is somewhere is left alone.
 */
const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(200); });
const press = async (name: string) => {
  const button = screen.getByRole('button', { name });
  button.focus();
  await act(async () => button.click());
  await settle();
};

function Page({ children, before }: { children: ReactNode; before?: ReactNode }) {
  const mainRef = useRef<HTMLElement>(null);
  useFocusInPlace(mainRef);
  return <>{before}<main ref={mainRef} tabIndex={-1} data-testid="main">{children}</main></>;
}

function Shell() {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  return (
    <Page before={<nav><button onClick={() => navigate('/devices')}>sidebar link</button></nav>}>
      {pathname === '/phones'
        ? <div key="phones"><button onClick={() => navigate('/phones/1')}>phone card</button></div>
        : <div key="other">another page</div>}
    </Page>
  );
}
const openShell = () => render(<MemoryRouter initialEntries={['/phones']}><Shell /></MemoryRouter>);

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

/**
 * A chart and the motion grid of a camera are SVG. Their focus draws something, a tooltip or the cursor, and with that
 * change the focus was taken from them: they counted as gone, and the Tab key went back into them for ever (E1833).
 */
describe('an SVG part that has the focus', () => {
  function Grid() {
    const [cursor, setCursor] = useState(false);
    const [there, setThere] = useState(true);
    return (
      <Page>
        <div data-testid="around">
          {there && (
            <svg data-testid="chart" tabIndex={0} onKeyDown={() => setThere(false)}>
              <g data-testid="grid" tabIndex={0} onFocus={() => setCursor(true)} onBlur={() => setCursor(false)}>{cursor && <rect data-testid="cursor" />}</g>
            </svg>
          )}
          <span data-testid="tip">{cursor ? <b>row 1</b> : null}</span>
        </div>
      </Page>
    );
  }

  it('keeps it while it draws its cursor', async () => {
    render(<Grid />);
    act(() => screen.getByTestId('grid').focus());
    expect(screen.getByTestId('cursor')).toBeInTheDocument();
    await settle();
    expect(document.activeElement).toBe(screen.getByTestId('grid'));
  });

  it('gives it to the part around it once it is really gone', async () => {
    render(<Grid />);
    act(() => screen.getByTestId('chart').focus());
    await settle();
    expect(document.activeElement).toBe(screen.getByTestId('chart'));
    fireEvent.keyDown(screen.getByTestId('chart'), { key: 'x' });
    await settle();
    expect(document.activeElement).toBe(screen.getByTestId('around').querySelector('span'));
  });
});

describe('a page change', () => {
  it('moves focus it took away to the main content', async () => {
    openShell();
    await press('phone card');
    expect(document.activeElement).toBe(screen.getByTestId('main'));
  });

  it('leaves focus in the menu alone, also when what had it in the page before is gone', async () => {
    openShell();
    screen.getByRole('button', { name: 'phone card' }).focus();
    await press('sidebar link');
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'sidebar link' }));
    (document.activeElement as HTMLElement).blur();
    await settle();
    expect(document.activeElement).toBe(document.body);
  });

  it('counts a page as gone that React only hides while the code of the next one loads', async () => {
    // The first visit of every page: the old one stays in the document with display: none.
    const shown = (el: Element) => !el.closest('[style*="none"]');
    HTMLElement.prototype.checkVisibility = function check() { return shown(this); };
    try {
      function Loads() {
        const [loading, setLoading] = useState(false);
        return (
          <Page>
            <div style={loading ? { display: 'none' } : undefined}><button onClick={() => setLoading(true)}>alert rules</button></div>
            {loading && <p>loading</p>}
          </Page>
        );
      }
      render(<Loads />);
      await press('alert rules');
      expect(document.activeElement).toBe(screen.getByTestId('main'));
    } finally {
      delete (HTMLElement.prototype as Partial<HTMLElement>).checkVisibility;
    }
  });

  it('gives the focus back to what was only hidden while something new loaded', async () => {
    // The tab "Jobs" of the firmware page: after the first arrow key the strip had lost the keyboard.
    HTMLElement.prototype.checkVisibility = function check() { return !this.closest('[style*="none"]'); };
    try {
      let loaded = () => {};
      function Tabs() {
        const [state, setState] = useState<'list' | 'loading' | 'jobs'>('list');
        loaded = () => setState('jobs');
        return (
          <Page>
            <div style={state === 'loading' ? { display: 'none' } : undefined}>
              <button role="tab" aria-selected={state !== 'list'} onClick={() => setState('loading')}>Jobs</button>
              {state === 'jobs' && <p>all jobs</p>}
            </div>
            {state === 'loading' && <p>loading</p>}
          </Page>
        );
      }
      render(<Tabs />);
      const tab = screen.getByRole('tab', { name: 'Jobs' });
      tab.focus();
      await act(async () => tab.click());
      await settle();
      expect(screen.getByTestId('main')).toHaveFocus();
      await act(async () => loaded());
      expect(tab).toHaveFocus();
    } finally {
      delete (HTMLElement.prototype as Partial<HTMLElement>).checkVisibility;
    }
  });

  it('does nothing on a page nobody touched yet', async () => {
    // The first Tab landed inside the page, past "Skip to main content" and the menu.
    function Opens() {
      const [site, setSite] = useState('');
      useEffect(() => setSite('hq'), []);
      return <Page>{site ? <p>hq</p> : <button>card</button>}</Page>;
    }
    render(<Opens />);
    await settle();
    expect(screen.getByText('hq')).toBeInTheDocument();
    expect(document.activeElement).toBe(document.body);
  });
});

describe('a part of the page that goes away', () => {
  it('leaves the focus on the form that took the place of the list', async () => {
    function Providers() {
      const [form, setForm] = useState(false);
      return (
        <Page>
          <div>
            <h1>Sign-in</h1>
            {form ? <form aria-label="provider"><input aria-label="name" /></form> : <section><button onClick={() => setForm(true)}>Add provider</button></section>}
            <p>footer</p>
          </div>
        </Page>
      );
    }
    render(<Providers />);
    await press('Add provider');
    expect(document.activeElement).toBe(screen.getByRole('form', { name: 'provider' }));
    // Its mark goes with the focus: the place is no stop of its own.
    screen.getByRole('textbox', { name: 'name' }).focus();
    expect(screen.getByRole('form', { name: 'provider' })).not.toHaveAttribute('tabindex');
  });

  function Rows() {
    const [rows, setRows] = useState(['a', 'b', 'c']);
    return (
      <Page>
        <ul>{rows.map((r) => <li key={r} data-testid={r}><button onClick={() => setRows(rows.filter((x) => x !== r))}>Remove {r}</button></li>)}</ul>
      </Page>
    );
  }

  it('goes to the row that moved up, and from the last one to the row before it', async () => {
    render(<Rows />);
    await press('Remove b');
    expect(document.activeElement).toBe(screen.getByTestId('c'));
    await press('Remove c');
    expect(document.activeElement).toBe(screen.getByTestId('a'));
  });

  it('never lands on a button by itself: a second Enter would press it', async () => {
    function Actions() {
      const [on, setOn] = useState(true);
      return <Page><div data-testid="actions">{on && <button onClick={() => setOn(false)}>Dismiss</button>}<button>Delete</button></div></Page>;
    }
    render(<Actions />);
    await press('Dismiss');
    expect(document.activeElement).toBe(screen.getByTestId('actions'));
  });

  it('stands in the next row and does not open it: a second Enter did', async () => {
    const open = vi.fn();
    function Opening() {
      const [rows, setRows] = useState(['a', 'b']);
      const key = (r: string) => (e: React.KeyboardEvent) => { if (e.target === e.currentTarget && e.key === 'Enter') open(r); };
      return (
        <Page>
          <table><tbody>{rows.map((r) => (
            <tr key={r} tabIndex={0} onKeyDown={key(r)}>
              <td data-testid={`cell-${r}`}>{r}</td><td><button onClick={() => setRows(rows.filter((x) => x !== r))}>Remove {r}</button></td>
            </tr>
          ))}</tbody></table>
        </Page>
      );
    }
    render(<Opening />);
    await press('Remove a');
    expect(document.activeElement).toBe(screen.getByTestId('cell-b'));
    fireEvent.keyDown(document.activeElement!, { key: 'Enter' });
    expect(open).not.toHaveBeenCalled();
  });

  it('does not stand inside a part that is one button', async () => {
    function InButton() {
      const [on, setOn] = useState(true);
      return <Page><div data-testid="list"><div role="button" tabIndex={0} aria-label="Open"><div>{on && <span tabIndex={0} data-testid="note" onKeyDown={() => setOn(false)}>note</span>}<p>text</p></div></div></div></Page>;
    }
    render(<InButton />);
    act(() => screen.getByTestId('note').focus());
    fireEvent.keyDown(screen.getByTestId('note'), { key: 'x' });
    await settle();
    expect(document.activeElement).toBe(screen.getByTestId('list'));
  });

  it('does not stand on the card around it either, when that card opens something', async () => {
    function InCard() {
      const [on, setOn] = useState(true);
      return <Page><div data-testid="list"><div role="group" aria-label="Card" tabIndex={0} data-testid="card">{on && <button onClick={() => setOn(false)}>Dismiss</button>}</div></div></Page>;
    }
    render(<InCard />);
    await press('Dismiss');
    expect(document.activeElement).toBe(screen.getByTestId('list'));
  });

  it('comes back to the place when the button went while its window was open', async () => {
    let close = () => {}; // the test closes the window: a timer of its own could run out before the first look
    function Asks() {
      const [step, setStep] = useState('list');
      return (
        <Page>
          <ul>
            {step !== 'gone' && step !== 'closing' && <li><button onClick={() => setStep('ask')}>Delete row</button></li>}
            <li data-testid="next">next row</li>
          </ul>
          {(step === 'ask' || step === 'closing') && createPortal(
            <div role="dialog"><button autoFocus onClick={() => { setStep('closing'); close = () => setStep('gone'); }}>Yes</button></div>, document.body)}
        </Page>
      );
    }
    render(<Asks />);
    await press('Delete row');
    await press('Yes');
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Yes' }));
    act(() => close());
    await settle();
    expect(document.activeElement).toBe(screen.getByTestId('next'));
  });

  it('leaves the focus to a part that takes it itself, and to a click beside it', async () => {
    function Own() {
      const [open, setOpen] = useState(false);
      const field = useRef<HTMLInputElement>(null);
      useEffect(() => { if (open) setTimeout(() => field.current?.focus(), 20); }, [open]);
      return <Page><div>{open ? <input aria-label="own" ref={field} /> : <button onClick={() => setOpen(true)}>Open</button>}</div></Page>;
    }
    const { unmount } = render(<Own />);
    await press('Open');
    expect(document.activeElement).toBe(screen.getByRole('textbox', { name: 'own' }));
    unmount();
    render(<Rows />);
    const b = screen.getByRole('button', { name: 'Remove b' });
    b.focus();
    b.blur(); // the click on an empty part of the page
    await settle();
    await act(async () => b.click()); // and the row goes later
    await settle();
    expect(document.activeElement).toBe(document.body);
  });
});
