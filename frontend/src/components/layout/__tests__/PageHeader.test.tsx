// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Server, Plus, Download } from 'lucide-react';
import { PageHeader } from '../PageHeader';

describe('PageHeader', () => {
  it('renders title and description', () => {
    render(
      <PageHeader
        icon={Server}
        title="Controllers"
        description="Manage network controllers"
      />
    );
    expect(screen.getByText('Controllers')).toBeInTheDocument();
    expect(screen.getByText('Manage network controllers')).toBeInTheDocument();
  });

  it('prefers subtitle over description when both are passed', () => {
    render(
      <PageHeader
        title="Controllers"
        subtitle="From subtitle"
        description="From description"
      />
    );
    expect(screen.getByText('From subtitle')).toBeInTheDocument();
    expect(screen.queryByText('From description')).not.toBeInTheDocument();
  });

  it('fires onRefresh when refresh button is clicked', async () => {
    const onRefresh = vi.fn();
    const user = userEvent.setup();
    render(
      <PageHeader title="Controllers" onRefresh={onRefresh} />
    );
    // The refresh button has an icon · find it by its accessible role
    const buttons = screen.getAllByRole('button');
    // First (and likely only) button in this minimal config is Refresh
    await user.click(buttons[0]);
    expect(onRefresh).toHaveBeenCalledOnce();
  });

  it('spins the refresh button until a returned promise settles', async () => {
    // `refreshing` is usually a query's isLoading, which a refetch of cached
    // data never sets: the button gave no feedback at all. A promise returned
    // by onRefresh now drives the spinner on its own.
    let resolve!: () => void;
    const onRefresh = vi.fn(() => new Promise<void>((r) => { resolve = r; }));
    const user = userEvent.setup();
    render(<PageHeader title="Controllers" onRefresh={onRefresh} />);
    const button = screen.getAllByRole('button')[0];
    await user.click(button);
    expect(button).toHaveAttribute('aria-busy', 'true');
    expect(button).toHaveFocus();
    await user.click(button); // a second press while it reads does nothing
    resolve();
    await vi.waitFor(() => expect(button).not.toHaveAttribute('aria-busy'), { timeout: 2000 });
    expect(onRefresh).toHaveBeenCalledOnce();
  });

  it('renders primaryAction with label and fires onClick', async () => {
    const onClick = vi.fn();
    const user = userEvent.setup();
    render(
      <PageHeader
        title="Controllers"
        primaryAction={{ label: 'Add Controller', icon: Plus, onClick }}
      />
    );
    await user.click(screen.getByRole('button', { name: /add controller/i }));
    expect(onClick).toHaveBeenCalledOnce();
  });

  it('renders secondaryActions and fires their onClick handlers', async () => {
    const onExport = vi.fn();
    const user = userEvent.setup();
    render(
      <PageHeader
        title="Controllers"
        secondaryActions={[{ label: 'Export CSV', icon: Download, onClick: onExport }]}
      />
    );
    await user.click(screen.getByRole('button', { name: /export csv/i }));
    expect(onExport).toHaveBeenCalledOnce();
  });

  it('hides actions where hidden=true', () => {
    render(
      <PageHeader
        title="Controllers"
        secondaryActions={[
          { label: 'Visible', onClick: () => {} },
          { label: 'Hidden one', onClick: () => {}, hidden: true },
        ]}
      />
    );
    expect(screen.getByRole('button', { name: 'Visible' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Hidden one' })).not.toBeInTheDocument();
  });

  it('renders the actions slot (v2 style) verbatim', () => {
    render(
      <PageHeader
        title="Controllers"
        actions={<button data-testid="custom-actions">Custom</button>}
      />
    );
    expect(screen.getByTestId('custom-actions')).toBeInTheDocument();
  });

  it('gives a long title a second line, the full text on hover, and hides the decorative icon', () => {
    const title = 'Gateway core-fw-01.branch-office-west.example.internal configuration';
    render(<PageHeader title={title} icon={Server} />);
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading).toHaveAccessibleName(title);
    expect(heading.querySelector('span.line-clamp-2')).toHaveAttribute('title', title);
    expect(heading.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
  });

  it('keeps room for the title when there are many actions', () => {
    // Five actions took the whole row and squeezed a PBX title to "FreePBX…"; the actions now wrap instead.
    const { container } = render(
      <PageHeader title="FreePBX Voice" onRefresh={() => {}} secondaryActions={[{ label: 'A' }, { label: 'B' }]} />,
    );
    const [titleColumn, actions] = Array.from(container.firstElementChild!.children);
    expect(titleColumn).toHaveClass('sm:flex-1', 'sm:min-w-64');
    // They go below the title when they do not fit beside it.
    expect(titleColumn?.parentElement).toHaveClass('sm:flex-wrap');
    expect(actions).toHaveClass('flex-wrap', 'sm:shrink');
  });

  it('makes a lone Back link tall enough for a finger', () => {
    const { container } = render(<PageHeader title="HQ switch" breadcrumbs={<a href="/switches">Back</a>} />);
    // The link is one line of small text (20px); jsdom has no sizes, so the rule itself is checked.
    const row = container.querySelector('a')!.parentElement!;
    expect(row).toHaveClass('[&>a]:min-h-6', '[&>button]:min-h-6');
  });
});
