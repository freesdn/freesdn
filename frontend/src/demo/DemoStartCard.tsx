// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { ArrowRight, Clock, Router, Shield, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { demoIds } from './identity';
import { isDemoMode } from './mode';

/** The firewall with changes waiting in the sample data (demoStartCard.test.tsx). */
const FIREWALL = demoIds.opnsense;

const STARTS = [
  { key: 'devices', icon: Router, to: '/devices' },
  { key: 'firewall', icon: Shield, to: `/firewall/gateways/${FIREWALL}` },
  { key: 'changes', icon: Clock, to: `/gateway/pending?controller=${FIREWALL}` },
] as const;

const CLOSED = 'freesdn-demo-start-closed';

/** On the demo's dashboard only: what FreeSDN is, and three places worth opening first. */
export function DemoStartCard() {
  const { t } = useTranslation('common');
  const [closed, setClosed] = useState(() => {
    try { return sessionStorage.getItem(CLOSED) === '1'; } catch { return false; }
  });
  if (!isDemoMode || closed) return null;
  const close = () => {
    try { sessionStorage.setItem(CLOSED, '1'); } catch { /* the card comes back on the next page load */ }
    setClosed(true);
  };
  return (
    <Card>
      <CardContent noOffset className="relative space-y-4 p-4 sm:p-6">
        <div className="max-w-3xl pr-10">
          <h2 className="font-semibold">{t('DemoStart.title')}</h2>
          <p className="mt-1 text-sm text-muted-foreground">{t('DemoStart.body')}</p>
        </div>
        <Button variant="ghost" size="icon" className="absolute right-2 top-2" onClick={close} aria-label={t('DemoStart.close')}>
          <X className="h-4 w-4" />
        </Button>
        <ul className="grid gap-3 sm:grid-cols-3">
          {STARTS.map(({ key, icon: Icon, to }) => (
            <li key={key}>
              <Link to={to} className="flex h-full items-start gap-3 rounded-md border border-border p-3 text-sm transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                <Icon className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
                <span className="flex-1">
                  <span className="block font-medium">{t(`DemoStart.${key}.title`)}</span>
                  <span className="block text-muted-foreground">{t(`DemoStart.${key}.body`)}</span>
                </span>
                <ArrowRight className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              </Link>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
