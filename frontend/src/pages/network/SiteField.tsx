// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The site a new VLAN or WiFi network belongs to. Shown in the create dialogs while "All sites" is selected. */
import { useTranslation } from 'react-i18next';
import { useWritableSites } from '@/components/auth/writeAccess';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useSiteStore } from '@/stores/siteStore';

export function SiteField({ value, onChange }: { value: string | undefined; onChange: (siteId: string) => void }) {
  const { t } = useTranslation('network');
  const sites = useWritableSites(useSiteStore((s) => s.sites));
  return (
    <div className="space-y-2">
      <Label htmlFor="new-network-site">{t('SiteField.label')}</Label>
      <Select value={value ?? ''} onValueChange={onChange}>
        <SelectTrigger id="new-network-site" aria-label={t('SiteField.label')}>
          <SelectValue placeholder={t('SiteField.placeholder')} />
        </SelectTrigger>
        <SelectContent>
          {sites.map((s) => (
            <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
          ))}
        </SelectContent>
      </Select>
      <p className="text-xs text-muted-foreground">{t('SiteField.help')}</p>
    </div>
  );
}
