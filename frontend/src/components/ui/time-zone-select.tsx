// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { browserZone, timezoneChoices } from '@/lib/timezones';

/** The time zone a schedule runs in. */
export function TimeZoneSelect({ value, onChange, label }: { value: string; onChange: (zone: string) => void; label: string }) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {timezoneChoices(value, browserZone()).map((zone) => (
          <SelectItem key={zone} value={zone}>{zone}</SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
