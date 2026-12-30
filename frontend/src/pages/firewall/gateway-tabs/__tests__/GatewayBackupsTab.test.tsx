import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { GatewayBackupsTab, type GatewayBackupsTabProps } from '../GatewayBackupsTab';
import { signInAs } from '@/pages/voip/__tests__/viewOnly';

// The key, and the values a sentence is filled with.
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string, values?: Record<string, unknown>) => {
  if (key === 'GatewayWords.row.named') return `${values?.action}: ${values?.name}`;
  const said = ['added', 'removed', 'shown', 'timestamp'].filter((k) => values && k in values).map((k) => `${k}=${values![k]}`);
  return said.length ? `${key} ${said.join(' ')}` : key;
} }) }));

const prefix = 'GatewayBackupsTab.diff.';
const complete = {
  comparison_available: true,
  has_changes: false,
  diff_lines: [] as string[],
  current_size: 12,
  backup_size: 12,
  summary: '0 additions, 0 deletions',
};
const base = {
  backups: [], backupsLoading: false, onCreateBackup: vi.fn(), isCreating: false,
  onRevertBackup: vi.fn(), onDeleteBackup: vi.fn(), onDownloadConfig: vi.fn(),
  configDiffLoading: false, configDiffData: undefined,
};
function show(extra: Record<string, unknown>) {
  return render(<GatewayBackupsTab {...({ ...base, ...extra } as GatewayBackupsTabProps)} />);
}

beforeEach(() => {
  // The export and the comparison are for super admins.
  signInAs('super_admin', ['*']);
});

describe('gateway configuration comparison availability', () => {
  const unknown = [
    undefined, null, {},
    { ...complete, comparison_available: false },
    { ...complete, comparison_available: undefined },
    { ...complete, has_changes: undefined },
    { ...complete, has_changes: 'false' },
    { ...complete, has_changes: null },
    { ...complete, diff_lines: undefined },
    { ...complete, diff_lines: '+old' },
    { ...complete, has_changes: true, diff_lines: [{}] },
    { ...complete, diff_lines: ['+new'] },
    { ...complete, has_changes: true },
    { ...complete, backup_size: 0 },
  ];
  it.each(unknown.map((data, index) => ({ data, index })))('shows unavailable for incomplete payload $index', ({ data }) => {
    show({ configDiffData: { data } });
    expect(screen.getByText(prefix + 'unavailable')).toBeInTheDocument();
    expect(screen.queryByText(prefix + 'noChanges')).not.toBeInTheDocument();
    expect(screen.queryByText(prefix + 'changesDetected')).not.toBeInTheDocument();
  });

  it.each([false, true])('hides stale comparison on request error, changes=%s', (changed) => {
    show({ configDiffError: true, configDiffData: { data: {
      ...complete, has_changes: changed, diff_lines: changed ? ['+stale-private-data'] : [],
    } } });
    expect(screen.getByText(prefix + 'unavailable')).toBeInTheDocument();
    expect(screen.queryByText(prefix + 'noChanges')).not.toBeInTheDocument();
    expect(screen.queryByText(prefix + 'changesDetected')).not.toBeInTheDocument();
    expect(screen.queryByText('+stale-private-data')).not.toBeInTheDocument();
  });

  it.each([false, true])('loading hides stale comparison, changes=%s', (changed) => {
    show({ configDiffLoading: true, configDiffData: { data: {
      ...complete, has_changes: changed, diff_lines: changed ? ['+stale-private-data'] : [],
    } } });
    expect(screen.getByText(prefix + 'generating')).toBeInTheDocument();
    expect(screen.queryByText(prefix + 'noChanges')).not.toBeInTheDocument();
    expect(screen.queryByText(prefix + 'changesDetected')).not.toBeInTheDocument();
    expect(screen.queryByText('+stale-private-data')).not.toBeInTheDocument();
  });

  it.each([false, true])('renders a complete valid comparison, changes=%s', (changed) => {
    show({ configDiffData: { data: {
      ...complete, has_changes: changed, diff_lines: changed ? ['+new-owned-data'] : [],
    } } });
    expect(screen.getByText(prefix + (changed ? 'changesDetected' : 'noChanges'))).toBeInTheDocument();
    expect(screen.queryByText(prefix + 'unavailable')).not.toBeInTheDocument();
    if (changed) expect(screen.getByText('+new-owned-data')).toBeInTheDocument();
  });

  it.each([true, false])('names the history entry it compared with, named=%s', (named) => {
    // OPNsense: the entry before the running configuration (the last change).
    show({ configDiffData: { data: {
      ...complete,
      compared_with: named
        ? { filename: 'config-1.xml', timestamp: '2026-12-05T20:03:43+00:00', description: 'rule added' }
        : null,
    } } });
    expect(screen.getByText(prefix + 'noChanges')).toBeInTheDocument();
    const said = screen.queryByText((text) => text.startsWith(prefix + 'comparedWith'));
    expect(said !== null).toBe(named);
    // The date as the list above shows it, not the raw 2026-12-05T20:03:43+00:00.
    if (said) expect(said).not.toHaveTextContent('2026-12-05T20:03:43+00:00');
  });

  it.each([true, false])('says when the comparison was cut, cut=%s', (cut) => {
    // The server sends at most 5000 lines and counts only those: "4998 additions, 0 deletions" read like the whole change.
    show({ configDiffData: { data: {
      ...complete, has_changes: true, truncated: cut, summary: '2 additions, 1 deletions',
      diff_lines: ['--- config-1.xml', '+++ Running Config', '@@ -1 +1 @@', '-old', '+new', '+newer'],
    } } });
    expect(screen.getByText(prefix + 'lines added=2 removed=1')).toBeInTheDocument();
    expect(screen.queryByText('2 additions, 1 deletions')).not.toBeInTheDocument();
    expect(screen.queryByText(prefix + 'cut shown=6') !== null).toBe(cut);
  });

  it('allows an explicit retry without triggering a device write', () => {
    const retry = vi.fn();
    show({ onRetryConfigDiff: retry });
    fireEvent.click(screen.getByRole('button', { name: prefix + 'retry' }));
    expect(retry).toHaveBeenCalledOnce();
    expect(base.onCreateBackup).not.toHaveBeenCalled();
    expect(base.onRevertBackup).not.toHaveBeenCalled();
    expect(base.onDeleteBackup).not.toHaveBeenCalled();
  });
});

describe('gateway backup list', () => {
  // OPNsense sends `time_iso` and the size in bytes. The table printed both raw: "2026-12-07T03:00:00+00:00" and
  // "48,213 B". The date is now in the reader's locale (raw value in the tooltip) and the size in KiB/MiB.
  const row = { filename: 'config-1764990000.xml', timestamp: '2026-12-07T03:00:00+00:00', size_bytes: 48213, description: '' };

  it('shows a readable date and size, keeping the exact values as tooltips', () => {
    show({ backups: [row] });
    expect(screen.queryByText(row.timestamp)).not.toBeInTheDocument();
    expect(screen.getByTitle(row.timestamp).textContent).toMatch(/2026/);
    expect(screen.queryByText(/48,213 B/)).not.toBeInTheDocument();
    expect(screen.getByText('47.1 KB')).toBeInTheDocument();
  });

  it('names every button after its backup', () => {
    show({ backups: [row, { ...row, filename: 'config-1764990001.xml' }] });
    for (const name of ['config-1764990000.xml', 'config-1764990001.xml']) {
      expect(screen.getByRole('button', { name: `GatewayBackupsTab.actions.revert: ${name}` })).toBeEnabled();
    }
  });

  it('shows a timestamp that is not a date as sent', () => {
    show({ backups: [{ ...row, timestamp: 'last night' }] });
    expect(screen.getByText('last night')).toBeInTheDocument();
  });
});
