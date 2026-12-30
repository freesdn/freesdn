// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * One ping, traceroute or DNS lookup result from a gateway or switch, read as figures instead of raw JSON.
 *
 * The switch endpoints answer `{success, message, data}` (the controller's own reply in `data`). The gateway service
 * answers `{gateway_id, vendor, result}`, and each vendor's `result` has its own shape:
 * - OPNsense and pfSense ping: `packets_sent`, `packets_received`, `loss_pct`, `min_ms` / `avg_ms` / `max_ms` /
 *   `stddev_ms` (pfSense keeps its command `output` too);
 * - OPNsense traceroute: `hops` (`hop`, `address`, `host`, `as`, `probes`) and a `notice`.
 * - OpenWrt: the command's `output` and `errors` text.
 * - MikroTik: `results`, RouterOS's own rows.
 * - OPNsense DNS lookup: `hostname`, `results` (`type`, `name`, `ttl`, `value`), and the `server` and `query_time`
 *   of a forward lookup (419459b89); a reverse lookup is one PTR row, or none.
 * - Any vendor that could not run it: `{error}`.
 * A shape this does not know is still shown, as a key and value list or, nested, as JSON.
 */
import { useTranslation } from 'react-i18next';
import { formatPercent } from '@/lib/number';

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const isPrimitive = (v: unknown) => v == null || ['string', 'number', 'boolean'].includes(typeof v);
const text = (v: unknown) => (v == null || v === '' ? '-' : String(v));

const PRE = 'text-xs bg-muted p-3 rounded-lg overflow-auto max-h-[200px] font-mono whitespace-pre-wrap break-words';
const SUMMARY = ['packets_sent', 'packets_received', 'loss_pct', 'min_ms', 'avg_ms', 'max_ms', 'stddev_ms'] as const;

/** A list of flat rows (RouterOS answers) as a table with every key the rows use; `labels` names the known keys. */
function RowsTable({ rows, labels = {} }: { rows: Obj[]; labels?: Record<string, string> }) {
  const keys = [...new Set(rows.flatMap((r) => Object.keys(r).filter((k) => isPrimitive(r[k]))))];
  return (
    <div className="overflow-auto max-h-[260px] rounded-lg border border-border/50">
      <table className="w-full text-xs">
        <thead className="bg-muted/50 text-muted-foreground">
          <tr>{keys.map((k) => <th key={k} scope="col" className="px-2 py-1 text-left font-medium">{labels[k] ?? k}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-t border-border/50">
              {keys.map((k) => <td key={k} className="px-2 py-1 font-mono">{text(r[k])}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Pairs({ items }: { items: [string, string][] }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs rounded-lg bg-muted p-3">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted-foreground">{k}</dt>
          <dd className="font-mono wrap-anywhere">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function DiagnosticResult({ value }: { value: unknown }) {
  const { t } = useTranslation('common');
  const k = (key: string, opts?: Obj) => t(`diagnosticResult.${key}`, opts);

  // The service wraps every reply in `result`.
  let v = value;
  // The switch endpoints' envelope: a refusal carries only its message; a success carries the reply in `data`.
  if (isObj(v) && typeof v.success === 'boolean' && Object.keys(v).every((key) => ['success', 'message', 'data'].includes(key))) {
    const message = typeof v.message === 'string' ? v.message.trim() : '';
    if (v.success === false || v.data == null) {
      return v.success === false
        ? <p role="alert" className="text-sm text-destructive">{k('failed', { error: message || '-' })}</p>
        : <p className="text-xs text-muted-foreground">{message || k('noOutput')}</p>;
    }
    v = v.data;
  }
  while (isObj(v) && 'result' in v && Object.keys(v).every((key) => ['result', 'target', 'gateway_id', 'vendor'].includes(key))) {
    v = v.result;
  }

  if (typeof v === 'string') return <pre className={PRE}>{v}</pre>;
  if (Array.isArray(v)) {
    return v.every(isObj) && v.length > 0 ? <RowsTable rows={v} /> : <pre className={PRE}>{JSON.stringify(v, null, 2)}</pre>;
  }
  if (!isObj(v)) return <pre className={PRE}>{text(v)}</pre>;

  const error = typeof v.error === 'string' && v.error.trim() ? v.error.trim() : null;
  const failed = error ? (
    <p role="alert" className="text-sm text-destructive">{k('failed', { error })}</p>
  ) : null;

  if (SUMMARY.some((key) => v[key] != null)) {
    const ms = (key: string) => (typeof v[key] === 'number' ? k('ms', { value: v[key] }) : '-');
    return (
      <div className="space-y-2">
        <Pairs items={[
          [k('sent'), text(v.packets_sent)],
          [k('received'), text(v.packets_received)],
          [k('loss'), typeof v.loss_pct === 'number' ? `${formatPercent(v.loss_pct)}` : '-'],
          [k('min'), ms('min_ms')],
          [k('avg'), ms('avg_ms')],
          [k('max'), ms('max_ms')],
          [k('stddev'), ms('stddev_ms')],
        ]} />
        {failed}
      </div>
    );
  }

  if (Array.isArray(v.hops)) {
    const hops = v.hops.filter(isObj);
    const notice = typeof v.notice === 'string' && v.notice.trim() ? v.notice.trim() : null;
    return (
      <div className="space-y-2">
        <div className="overflow-auto max-h-[260px] rounded-lg border border-border/50">
          <table className="w-full text-xs">
            <thead className="bg-muted/50 text-muted-foreground">
              <tr>
                {(['hop', 'address', 'host', 'as', 'probes'] as const).map((c) => (
                  <th key={c} scope="col" className="px-2 py-1 text-left font-medium">{k(`hops.${c}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {hops.map((h, i) => (
                <tr key={i} className="border-t border-border/50">
                  <td className="px-2 py-1 tabular-nums">{text(h.hop)}</td>
                  <td className="px-2 py-1 font-mono">{text(h.address)}</td>
                  <td className="px-2 py-1 font-mono">{text(h.host)}</td>
                  <td className="px-2 py-1 font-mono">{text(h.as)}</td>
                  <td className="px-2 py-1 font-mono">{text(h.probes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {notice && <p className="text-xs text-muted-foreground">{notice}</p>}
        {failed}
      </div>
    );
  }

  if (typeof v.output === 'string' || typeof v.errors === 'string') {
    const out = typeof v.output === 'string' ? v.output.trim() : '';
    const errs = typeof v.errors === 'string' ? v.errors.trim() : '';
    return (
      <div className="space-y-2">
        {out ? <pre className={PRE}>{out}</pre> : !errs && <p className="text-xs text-muted-foreground">{k('noOutput')}</p>}
        {errs && <pre className={`${PRE} text-destructive`} aria-label={k('errors')}>{errs}</pre>}
        {failed}
      </div>
    );
  }

  // A DNS lookup's answer: its records, the server that gave them and how long it took.
  if (Array.isArray(v.results) && typeof v.hostname === 'string') {
    const rows = v.results.filter(isObj);
    const facts = ([['server', k('dns.server')], ['query_time', k('dns.queryTime')]] as const)
      .filter(([key]) => typeof v[key] === 'string' && (v[key] as string).trim() !== '')
      .map(([key, label]) => [label, String(v[key])] as [string, string]);
    const labels = Object.fromEntries((['type', 'name', 'ttl', 'value'] as const).map((key) => [key, k(`dns.${key}`)]));
    return (
      <div className="space-y-2">
        {rows.length > 0
          ? <RowsTable rows={rows} labels={labels} />
          : <p className="text-xs text-muted-foreground">{k('dns.noRecords', { hostname: v.hostname })}</p>}
        {facts.length > 0 && <Pairs items={facts} />}
        {failed}
      </div>
    );
  }

  if (Array.isArray(v.results)) {
    const rows = v.results.filter(isObj);
    return (
      <div className="space-y-2">
        {rows.length > 0 ? <RowsTable rows={rows} /> : <p className="text-xs text-muted-foreground">{k('noOutput')}</p>}
        {failed}
      </div>
    );
  }

  const rest = Object.entries(v).filter(([key]) => key !== 'error' && key !== 'target');
  if (rest.length === 0) return failed ?? <p className="text-xs text-muted-foreground">{k('noOutput')}</p>;
  if (rest.every(([, val]) => isPrimitive(val))) {
    return (
      <div className="space-y-2">
        <Pairs items={rest.map(([key, val]) => [key, text(val)])} />
        {failed}
      </div>
    );
  }
  return (
    <div className="space-y-2">
      <pre className={PRE}>{JSON.stringify(Object.fromEntries(rest), null, 2)}</pre>
      {failed}
    </div>
  );
}
