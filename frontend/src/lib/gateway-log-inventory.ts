// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

export interface GatewayLogEntry {
  timestamp: string;
  process: string;
  message: string;
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// RouterOS /log rows are {time, topics, message} (mikrotik client get_logs); pfSense's are {id, text}, the whole
// syslog line (pfREST /status/logs/*).
const fields = ['timestamp', 'date', '__timestamp__', 'time', 'process_name', 'process', 'facility', 'topics', 'line', 'message', 'msg', 'text'] as const;
function text(row: Record<string, unknown>, names: readonly string[]): string {
  for (const name of names) {
    const value = row[name];
    if (typeof value === 'number' || (typeof value === 'string' && value.length)) return String(value);
  }
  return '-';
}

// "Dec  6 22:19:30 fw-hq filterlog[1234]: 5,,,1000000103,igb0,...": time, host, process (pid dropped), message.
const SYSLOG = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+([^\s:[]+)(?:\[\d+\])?:\s?(.*)$/s;

function syslogLine(line: string): GatewayLogEntry {
  const m = SYSLOG.exec(line);
  return m ? { timestamp: m[1].replace(/\s+/g, ' '), process: m[2], message: m[3] || '-' } : { timestamp: '-', process: '-', message: line || '-' };
}

/** Unknown or mismatched responses must not look like a successful empty read. */
export function parseGatewayLogInventory(body: unknown, gatewayId: string, vendor: string): GatewayLogEntry[] | null {
  if (!record(body) || !gatewayId || !vendor || body.gateway_id !== gatewayId || body.vendor !== vendor
    || !Array.isArray(body.logs) || body.logs.length > 200) return null;
  const rows: GatewayLogEntry[] = [];
  for (const entry of body.logs) {
    if (!record(entry)) return null;
    for (const field of fields) {
      const value = entry[field];
      if (value !== undefined && value !== null && typeof value !== 'string'
        && !(typeof value === 'number' && Number.isFinite(value))) return null;
    }
    // A pfSense row is only the syslog line: read its parts from it.
    if (typeof entry.text === 'string' && fields.every((f) => f === 'text' || entry[f] === undefined || entry[f] === null)) {
      rows.push(syslogLine(entry.text));
      continue;
    }
    rows.push({
      timestamp: text(entry, ['timestamp', 'date', '__timestamp__', 'time']),
      process: text(entry, ['process_name', 'process', 'facility', 'topics']),
      message: text(entry, ['line', 'message', 'msg']),
    });
  }
  return rows;
}
