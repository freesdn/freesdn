// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';

/**
 * An on/off setting of a port. A switch when the server reported its state; when it did not, a choice of
 * "Not reported" (leave it alone), "On" and "Off", because a switch can only say on or off.
 * `keepLabel` names the first choice otherwise, `offOnly` leaves out "On" for a setting that can only be ended here.
 */
export function PortToggle({ label, reported, value, onChange, keepLabel, offOnly = false }: {
  label: string;
  reported: boolean | null;
  value: boolean | null;
  onChange: (value: boolean | null) => void;
  keepLabel?: string;
  offOnly?: boolean;
}) {
  const { t } = useTranslation('switches');
  if (reported !== null) return <Switch aria-label={label} checked={value === true} onCheckedChange={onChange} />;
  return (
    <Select
      value={value === null ? 'keep' : value ? 'on' : 'off'}
      onValueChange={(v) => onChange(v === 'keep' ? null : v === 'on')}
    >
      <SelectTrigger aria-label={label} className="w-40 shrink-0"><SelectValue /></SelectTrigger>
      <SelectContent>
        <SelectItem value="keep">{keepLabel ?? t('SwitchesPage.portDialog.notReported')}</SelectItem>
        {!offOnly && <SelectItem value="on">{t('SwitchesPage.portDialog.on')}</SelectItem>}
        <SelectItem value="off">{t('SwitchesPage.portDialog.off')}</SelectItem>
      </SelectContent>
    </Select>
  );
}
