// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** Settings of a port that FreeSDN shows and cannot change, with a line that says so. */
export function PortFacts({ facts, hint }: { facts: [label: string, value: string][]; hint: string }) {
  return (
    <div className="space-y-1">
      <dl className="space-y-1 text-sm">
        {facts.map(([label, value]) => (
          <div key={label} className="flex items-center justify-between gap-4">
            <dt className="font-medium">{label}</dt>
            <dd className="text-muted-foreground">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="text-xs text-muted-foreground">{hint}</p>
    </div>
  );
}
