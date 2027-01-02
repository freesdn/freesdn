// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { memo, useDeferredValue, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown, ChevronRight, Network } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { vendorLabel } from '@/components/ui/type-badge';
import { formatPercent } from '@/lib/number';
import { PRESSABLE_FOCUS } from '@/lib/pressable';
import { runningFigure } from '@/lib/runningFigure';
import { STATUS_TONE_DOT, statusText, statusTone } from '@/lib/statusText';
import { formatUptime, formatWatts } from './tabs/_formatters';
import type { SwitchDevice } from './switchDevice';

/**
 * One switch of the list. Every event of the network has the list read again, and with 450 switches a phone stopped
 * for seconds while it drew all of them: a row is drawn again only when its switch changed (the query keeps the
 * object of one that did not), and the browser leaves out the rows that are off the screen. Find in page still
 * finds them.
 */
const SwitchListRow = memo(function SwitchListRow({ sw, open, onToggle, onManage }: {
  sw: SwitchDevice;
  open: boolean;
  onToggle: (id: string) => void;
  onManage: (sw: SwitchDevice) => void;
}) {
  const { t } = useTranslation('switches');
  // A closed fold measures itself too, and each measurement has the browser lay out the page: no fold before the first opening.
  const [opened, setOpened] = useState(open);
  if (open && !opened) setOpened(true);
  return (
    <Card className="overflow-hidden [content-visibility:auto] [contain-intrinsic-size:auto_6rem]">
      <Collapsible
        open={open}
        onOpenChange={() => onToggle(sw.id)}
      >
          {/* A click anywhere on the header opens the row: the arrow button reaches over all of it (its `after`
              box), so it also carries the tooltip of the cut name and model. */}
          <CardHeader className="relative hover:bg-muted/50">
            {/* At phone width the name and model take the full row and
                the status and Manage go below; side by side, the name
                wrapped one word per line and the card clipped Manage. */}
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between" data-testid="switch-row-header">
              <div className="flex items-center gap-3 sm:gap-4 min-w-0">
                <CollapsibleTrigger
                  aria-label={t('SwitchesPage.list.detailsOf', { name: sw.name })}
                  title={[sw.name, [[vendorLabel(sw.vendor), sw.model].filter(Boolean).join(' '), sw.site_name].filter(Boolean).join(' • ')].filter(Boolean).join('\n')}
                  className={`shrink-0 cursor-pointer rounded-sm p-0.5 after:absolute after:inset-0 after:content-[''] ${PRESSABLE_FOCUS}`}
                >
                  {open ? (
                    <ChevronDown className="h-5 w-5" />
                  ) : (
                    <ChevronRight className="h-5 w-5" />
                  )}
                </CollapsibleTrigger>
                <Network className="hidden sm:block h-8 w-8 shrink-0 text-muted-foreground" />
                <div className="min-w-0">
                  <CardTitle className="text-base sm:text-xl break-words sm:truncate" title={sw.name}>{sw.name}</CardTitle>
                  <CardDescription className="break-words sm:truncate" title={[[vendorLabel(sw.vendor), sw.model].filter(Boolean).join(' '), sw.site_name].filter(Boolean).join(' • ')}>
                    {[[vendorLabel(sw.vendor), sw.model].filter(Boolean).join(' '), sw.site_name].filter(Boolean).join(' • ')}
                  </CardDescription>
                </div>
              </div>
              <div className="flex items-center justify-between gap-4 pl-9 sm:pl-0 shrink-0">
                <div className="sm:text-right">
                  <div className="flex items-center gap-2 sm:justify-end">
                    <div className={`h-2 w-2 rounded-full ${STATUS_TONE_DOT[statusTone(sw.status)]}`} />
                    <span>{statusText(t, sw.status)}</span>
                  </div>
                  <div className="text-sm text-muted-foreground whitespace-nowrap">
                    {t('SwitchesPage.list.portsUp', { count: sw.total_ports, up: sw.ports_up, total: sw.total_ports })}
                  </div>
                </div>
                <Button
                  variant="outline"
                  className="relative"
                  aria-label={t('SwitchesPage.actions.manageNamed', { name: sw.name })}
                  onClick={() => onManage(sw)}
                >
                  {t('SwitchesPage.actions.manage')}
                </Button>
              </div>
            </div>
          </CardHeader>

        {opened && (
          <CollapsibleContent>
            <CardContent className="pt-0">
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 py-4 border-t">
                <div>
                  <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.uptime')}</span>
                  <div className="font-medium">{formatUptime(runningFigure(sw, sw.uptime))}</div>
                </div>
                <div>
                  <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.cpu')}</span>
                  <div className="font-medium">{formatPercent(runningFigure(sw, sw.cpu_usage))}</div>
                </div>
                <div>
                  <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.memory')}</span>
                  <div className="font-medium">{formatPercent(runningFigure(sw, sw.memory_usage))}</div>
                </div>
                <div>
                  <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.poe')}</span>
                  <div className="font-medium">
                    {sw.poe_used == null && sw.poe_budget == null
                      ? '-'
                      : `${formatWatts(sw.poe_used)} / ${sw.poe_budget == null ? '-' : `${sw.poe_budget} W`}`}
                  </div>
                </div>
                <div>
                  <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.firmware')}</span>
                  <div className="flex items-center gap-1">
                    <span className="font-medium">{sw.firmware_version}</span>
                    {sw.update_available && (
                      <Badge variant="secondary" className="text-xs">{t('SwitchesPage.list.update')}</Badge>
                    )}
                  </div>
                </div>
                <div>
                  <span className="text-sm text-muted-foreground">{t('SwitchesPage.list.vlans')}</span>
                  <div className="font-medium">{sw.vlans_configured}</div>
                </div>
              </div>

              {/* Mini port visualization */}
              <div className="pt-4 border-t">
                <div className="text-sm text-muted-foreground mb-2">{t('SwitchesPage.list.portStatus')}</div>
                <div className="flex gap-1 flex-wrap">
                  {/* Up ports (green) */}
                  {Array.from({ length: sw.ports_up }, (_, i) => (
                    <div
                      key={`up-${i}`}
                      className="h-4 w-4 rounded bg-success"
                      title={t('SwitchesPage.list.portUp')}
                    />
                  ))}
                  {/* Down ports (yellow) */}
                  {Array.from({ length: sw.ports_down }, (_, i) => (
                    <div
                      key={`down-${i}`}
                      className="h-4 w-4 rounded bg-warning"
                      title={t('SwitchesPage.list.portDown')}
                    />
                  ))}
                  {/* Disabled ports (gray) */}
                  {Array.from({ length: sw.ports_disabled }, (_, i) => (
                    <div
                      key={`disabled-${i}`}
                      className="h-4 w-4 rounded bg-muted-foreground"
                      title={t('SwitchesPage.list.portDisabled')}
                    />
                  ))}
                </div>
              </div>
            </CardContent>
          </CollapsibleContent>
        )}
      </Collapsible>
    </Card>
  );
});

/** Drawn at once when the list opens: more than any screen holds. */
const AT_ONCE = 40;

/**
 * The switches of the page. The first ones are drawn at once and the others behind them in small slices, between
 * which the page answers: 451 in one go held a phone for seconds. Give it a key per site: the rows drawn late would
 * be those of the site before.
 */
export function SwitchList({ switches, open, onToggle, onManage }: {
  switches: SwitchDevice[];
  open: string[];
  onToggle: (id: string) => void;
  onManage: (sw: SwitchDevice) => void;
}) {
  const first = useMemo(() => switches.slice(0, AT_ONCE), [switches]);
  const drawn = useDeferredValue(switches, first);
  return (
    <div className="space-y-4">
      {drawn.map((sw) => (
        <SwitchListRow key={sw.id} sw={sw} open={open.includes(sw.id)} onToggle={onToggle} onManage={onManage} />
      ))}
    </div>
  );
}
