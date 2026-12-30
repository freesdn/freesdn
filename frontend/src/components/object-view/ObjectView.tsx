// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A controller's reply that FreeSDN does not model (an Omada config object, a gateway's live status), shown as a
 * readable list instead of a JSON dump. Keys stay as the device names them (monospace), so nothing is renamed or
 * guessed; values read plainly: Yes / No for booleans, lists joined, a list of records as a small table, a nested
 * object as an indented group. The raw reply stays one click away.
 *
 * A page that knows a reply's shape may pass `labels` (key to translated name): a known key then reads as its name,
 * with the device's key as its tooltip; any other key stays as the device names it.
 */
import { createContext, useContext } from 'react';
import { useTranslation } from 'react-i18next';
import { isZonedIso, zonedTime } from '@/lib/zonedTime';

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const isPrimitive = (v: unknown) => v == null || ['string', 'number', 'boolean'].includes(typeof v);
const MAX_DEPTH = 3;
const MAX_ROWS = 50;

const Labels = createContext<Record<string, string>>({});

function KeyName({ name }: { name: string }) {
  const label = useContext(Labels)[name];
  return label ? <span title={name}>{label}</span> : <span className="font-mono">{name}</span>;
}

function Scalar({ value }: { value: unknown }) {
  const { t } = useTranslation('common');
  if (value === true) return <>{t('yes')}</>;
  if (value === false) return <>{t('no')}</>;
  if (value == null || value === '') return <span className="text-muted-foreground">-</span>;
  // A device time that names its zone reads as the reader's date and time; the raw reply keeps the original.
  if (isZonedIso(value)) return <>{zonedTime(value)}</>;
  return <>{String(value)}</>;
}

function RecordsTable({ rows }: { rows: Obj[] }) {
  const { t } = useTranslation('common');
  const keys = [...new Set(rows.flatMap((r) => Object.keys(r).filter((k) => isPrimitive(r[k]))))];
  const shown = rows.slice(0, MAX_ROWS);
  return (
    <div className="space-y-1">
      <div className="overflow-auto max-h-72 rounded-md border border-border/50">
        <table className="w-full text-xs">
          <thead className="bg-muted/50 text-muted-foreground">
            <tr>{keys.map((k) => <th key={k} scope="col" className="px-2 py-1 text-left font-normal"><KeyName name={k} /></th>)}</tr>
          </thead>
          <tbody>
            {shown.map((r, i) => (
              <tr key={i} className="border-t border-border/50">
                {keys.map((k) => <td key={k} className="px-2 py-1"><Scalar value={r[k]} /></td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > shown.length && (
        <p className="text-xs text-muted-foreground">{t('objectView.moreRows', { shown: shown.length, count: rows.length })}</p>
      )}
    </div>
  );
}

function Value({ value, depth }: { value: unknown; depth: number }) {
  const { t } = useTranslation('common');
  if (Array.isArray(value)) {
    if (value.length === 0) return <span className="text-muted-foreground">{t('objectView.emptyList')}</span>;
    if (value.every(isPrimitive)) return <>{value.map((v) => (v == null ? '-' : String(v))).join(', ')}</>;
    if (value.every(isObj) && depth < MAX_DEPTH) return <RecordsTable rows={value} />;
  } else if (isObj(value)) {
    if (Object.keys(value).length === 0) return <span className="text-muted-foreground">-</span>;
    if (depth < MAX_DEPTH) return <Fields value={value} depth={depth + 1} />;
  } else {
    return <Scalar value={value} />;
  }
  return <pre className="text-xs whitespace-pre-wrap wrap-anywhere">{JSON.stringify(value, null, 2)}</pre>;
}

function Fields({ value, depth }: { value: Obj; depth: number }) {
  return (
    <dl className={depth > 0 ? 'mt-1 space-y-1 border-l border-border/50 pl-3' : 'space-y-1'}>
      {Object.entries(value).map(([key, v]) => {
        const block = (Array.isArray(v) && v.some((x) => !isPrimitive(x))) || (isObj(v) && Object.keys(v).length > 0);
        return (
          <div key={key} className={block ? 'text-xs' : 'flex flex-col gap-x-4 text-xs sm:flex-row'}>
            <dt className={block ? 'text-muted-foreground wrap-anywhere' : 'text-muted-foreground wrap-anywhere sm:w-48 sm:shrink-0'}><KeyName name={key} /></dt>
            <dd className="min-w-0 break-words"><Value value={v} depth={depth} /></dd>
          </div>
        );
      })}
    </dl>
  );
}

export function ObjectView({ value, emptyText, labels }: { value: unknown; emptyText?: string; labels?: Record<string, string> }) {
  const { t } = useTranslation('common');
  const empty = value == null || (isObj(value) && Object.keys(value).length === 0) || (Array.isArray(value) && value.length === 0);
  if (empty) return <p className="text-sm text-muted-foreground">{emptyText ?? t('objectView.empty')}</p>;
  return (
    <div className="space-y-3">
      <Labels.Provider value={labels ?? {}}>
        <div className="rounded-md bg-muted p-3 max-h-96 overflow-auto">
          {isObj(value) ? <Fields value={value} depth={0} /> : <div className="text-xs"><Value value={value} depth={0} /></div>}
        </div>
      </Labels.Provider>
      <details className="text-xs">
        <summary className="cursor-pointer text-muted-foreground">{t('objectView.raw')}</summary>
        <pre className="mt-2 overflow-auto rounded-md bg-muted p-3 max-h-72">{JSON.stringify(value, null, 2)}</pre>
      </details>
    </div>
  );
}
