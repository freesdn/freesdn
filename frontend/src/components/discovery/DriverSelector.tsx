// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * DriverSelector - Searchable driver selection list with recommendations.
 */

import { useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Star, Cpu, WifiIcon, Shield, Camera, Server, Check } from 'lucide-react';
import { SearchBar } from '@/components/ui/search-bar';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { vendorLabel, typeLabel } from '@/components/ui/type-badge';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { textMatches } from '@/lib/search';
import { capabilityText } from './driverText';

export interface DriverInfo {
  id: string;
  name: string;
  vendor: string;
  device_types: string[];
  capabilities?: string[];
  version?: string;
  description?: string;
}

interface DriverSelectorProps {
  drivers: DriverInfo[];
  selectedDriverId?: string;
  recommendedDriverId?: string;
  onSelect: (driver: DriverInfo) => void;
}

const VENDOR_ICONS: Record<string, React.ElementType> = {
  'tp-link': WifiIcon,
  omada: WifiIcon,
  hikvision: Camera,
  mikrotik: Cpu,
  opnsense: Shield,
  pfsense: Shield,
  grandstream: Server,
};

export default function DriverSelector({
  drivers,
  selectedDriverId,
  recommendedDriverId,
  onSelect,
}: DriverSelectorProps) {
  const { t } = useTranslation(['common', 'drivers']);
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    // The words of the list as well as the server's own ("Access point", "access_point").
    const result = drivers.filter(d =>
      [d.name, d.vendor, vendorLabel(d.vendor), ...d.device_types, ...d.device_types.map(typeLabel)]
        .some(word => textMatches(word, search))
    );
    // Sort: recommended first, then alphabetical
    return result.sort((a, b) => {
      if (a.id === recommendedDriverId) return -1;
      if (b.id === recommendedDriverId) return 1;
      return a.name.localeCompare(b.name);
    });
  }, [drivers, search, recommendedDriverId]);

  return (
    <div className="space-y-3">
      <SearchBar
        value={search}
        onChange={setSearch}
        placeholder={t('DriverSelector.searchPlaceholder')}
        resultCount={filtered.length}
      />
      <div className="max-h-[300px] overflow-y-auto space-y-1">
        {filtered.length === 0 && (
          <p className="text-sm text-muted-foreground text-center py-8">{t('DriverSelector.empty')}</p>
        )}
        {filtered.map(driver => {
          const isRecommended = driver.id === recommendedDriverId;
          const isSelected = driver.id === selectedDriverId;
          const VendorIcon = VENDOR_ICONS[driver.vendor?.toLowerCase()] || Server;

          return (
            <div
              key={driver.id}
              onClick={() => onSelect(driver)} {...pressable(() => onSelect(driver))}
              aria-pressed={isSelected}
              className={cn(PRESSABLE_FOCUS, 
                'p-3 rounded-lg border cursor-pointer transition-all flex items-start gap-3',
                isSelected
                  ? 'border-primary bg-primary/5 ring-1 ring-primary'
                  : 'border-border hover:border-primary/30 hover:bg-muted/30',
              )}
            >
              <div className="w-8 h-8 rounded flex items-center justify-center bg-muted shrink-0">
                <VendorIcon className="h-4 w-4" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-0.5">
                  <span title={driver.name} className="text-sm font-medium truncate">{driver.name}</span>
                  {isRecommended && (
                    <Badge className="text-[9px] bg-warning/10 text-warning border-warning/20">
                      <Star className="h-2.5 w-2.5 mr-0.5" /> {t('DriverSelector.recommended')}
                    </Badge>
                  )}
                  {isSelected && <Check className="h-4 w-4 text-primary shrink-0" />}
                </div>
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <span>{vendorLabel(driver.vendor)}</span>
                  {driver.version && <span>v{driver.version}</span>}
                </div>
                <div className="flex flex-wrap gap-1 mt-1.5">
                  {driver.device_types.slice(0, 3).map(type => (
                    <Badge key={type} variant="secondary" className="text-[9px]">
                      {typeLabel(type)}
                    </Badge>
                  ))}
                  {driver.device_types.length > 3 && <Badge variant="secondary" className="text-[9px]">+{driver.device_types.length - 3}</Badge>}
                  {driver.capabilities?.slice(0, 2).map(c => (
                    <Badge key={c} variant="outline" className="text-[9px]">{capabilityText(t, c)}</Badge>
                  ))}
                  {(driver.capabilities?.length ?? 0) > 2 && <Badge variant="outline" className="text-[9px]">+{driver.capabilities!.length - 2}</Badge>}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
