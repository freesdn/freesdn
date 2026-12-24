// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Loader2, ServerCrash } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { endSessionCheck, retrySessionCheck, useAuthStore } from '@/stores/authStore';

/**
 * Shown while the page start asks the server who is signed in. When the server does not say (too many requests, a
 * restart), the page says so and asks again by itself, instead of showing the sign-in page.
 */
export function SessionCheckScreen() {
  const { t } = useTranslation('common');
  const wait = useAuthStore((s) => s.sessionWait);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!wait) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [wait]);

  if (!wait) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background">
        <div className="flex flex-col items-center gap-4">
          <Loader2 className="h-8 w-8 animate-spin text-primary" />
          <p className="text-muted-foreground">{t('ProtectedRoute.loading')}</p>
        </div>
      </div>
    );
  }

  const seconds = Math.ceil((wait.retryAt - now) / 1000);
  return (
    <main className="min-h-screen flex items-center justify-center bg-background p-4">
      <div className="flex max-w-md flex-col items-center gap-4 text-center">
        <ServerCrash className="h-10 w-10 text-warning" aria-hidden="true" />
        <div role="status" className="space-y-2">
          <h1 className="text-2xl font-semibold">{t('ProtectedRoute.waiting.title')}</h1>
          <p className="text-muted-foreground">{t('ProtectedRoute.waiting.description')}</p>
          <p className="text-sm text-muted-foreground">{wait.message}</p>
        </div>
        <p className="text-sm tabular-nums">
          {seconds > 0 ? t('ProtectedRoute.waiting.nextTry', { seconds }) : t('ProtectedRoute.waiting.trying')}
        </p>
        <div className="flex flex-wrap justify-center gap-3">
          <Button onClick={retrySessionCheck} disabled={seconds <= 0}>{t('ProtectedRoute.waiting.tryNow')}</Button>
          <Button variant="outline" onClick={endSessionCheck}>{t('ProtectedRoute.waiting.signIn')}</Button>
        </div>
      </div>
    </main>
  );
}
