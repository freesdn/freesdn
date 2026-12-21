// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The steps of one VLAN distribution, as the engine recorded them.
 *
 * A failed step's error is the device's own reason. On OPNsense it lists the steps
 * to take there (OPNsense's API cannot give an interface an address), so it is shown
 * in full under the step instead of cut off after 150 pixels with the rest on hover,
 * which a phone cannot do. A step's status is "success", "failed" or "kept" (a row a
 * rollback left in place, with its reason); the page's distribution badges did not
 * know "success" and showed it raw. Since 27.01 a create step says whether it made the
 * thing or found it already there, and a removal step which create it undoes: what a
 * rollback removes is only what the distribution created.
 *
 * A removal record lists the rows it kept last, after verify_all, under the original
 * create step's name and tier (lab, 2026-12-07): shown in that order they read as
 * steps out of sequence, so they get their own "Left in place" group with the reason.
 *
 * A step the gateway saved but did not load (an OpenWrt reload it refused) is done, and its undo removes it, but it
 * is not running until the next reload; the backend lists why in `not_loaded`, and a retry carries the notes of the
 * run it retries. The step showed a plain "Completed" while the VLAN was not up (security review, Medium).
 */
import { useTranslation } from 'react-i18next';
import { Badge } from '@/components/ui/badge';
import type { DistributionStepResult } from '@/lib/api';
import { cn } from '@/lib/utils';
import { formatElapsedMs } from '@/lib/duration';

/** The backend's marker on a note a retry carried from the run it retries (distribution_service `_CARRIED`). */
const CARRIED = 'from the run this retries: ';

const STEP_STATUS: Record<string, { cls: string; key: string }> = {
  success: { cls: 'bg-success/10 text-success', key: 'GatewayPage.status.completed' },
  failed: { cls: 'bg-destructive/10 text-destructive', key: 'GatewayPage.status.failed' },
  kept: { cls: 'bg-muted text-muted-foreground', key: 'GatewayPage.status.kept' },
};

export function DistributionSteps({
  steps,
  actionLabel,
}: {
  steps: DistributionStepResult[];
  actionLabel: (action: string) => string;
}) {
  const { t } = useTranslation('gateway');
  const done = steps.filter((s) => s.status !== 'kept');
  const kept = steps.filter((s) => s.status === 'kept');
  const row = (step: DistributionStepResult, i: number) => {
        const status = STEP_STATUS[step.status] ?? { cls: 'bg-muted text-muted-foreground', key: '' };
        const isKept = step.status === 'kept';
        return (
          <div key={i} className="text-sm border rounded-md px-3 py-2">
            <div className="flex items-center gap-3">
              <Badge variant="outline" className="font-mono text-xs">T{step.tier}</Badge>
              <span className="font-medium">{actionLabel(step.action)}</span>
              {step.device_id && (
                <span title={step.device_id} className="text-xs text-muted-foreground font-mono truncate max-w-[120px]">{step.device_id}</span>
              )}
              <Badge variant="outline" className={cn('ml-auto', status.cls)}>
                {status.key ? t(status.key) : step.status}
              </Badge>
              {step.duration_ms != null && (
                <span className="text-xs text-muted-foreground">{formatElapsedMs(step.duration_ms)}</span>
              )}
            </div>
            {!isKept && (step.already_existed === true || step.created === true || step.undoes) && (
              <p className="mt-1.5 text-xs text-muted-foreground">
                {step.already_existed === true
                  ? t('GatewayPage.distribution.alreadyExisted')
                  : step.created === true
                    ? t('GatewayPage.distribution.created')
                    : t('GatewayPage.distribution.undoes', { action: actionLabel(step.undoes as string) })}
              </p>
            )}
            {!isKept && step.not_loaded && step.not_loaded.length > 0 && (
              <div className="mt-1.5 rounded-md border border-warning/30 bg-warning/5 px-2 py-1.5 text-xs">
                <p className="font-medium text-warning">{t('GatewayPage.distribution.notLoaded')}</p>
                <ul className="mt-1 list-disc pl-4 text-muted-foreground">
                  {step.not_loaded.map((note, j) => (
                    <li key={j} className="whitespace-pre-wrap break-words">
                      {note.startsWith(CARRIED)
                        ? t('GatewayPage.distribution.carriedNote', { note: note.slice(CARRIED.length) })
                        : note}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {step.reason && (
              <p className="mt-1.5 text-xs text-muted-foreground whitespace-pre-wrap break-words">
                {step.reason.charAt(0).toUpperCase() + step.reason.slice(1)}
              </p>
            )}
            {step.error && (
              <p className="mt-1.5 text-xs text-destructive whitespace-pre-wrap break-words">{step.error}</p>
            )}
          </div>
        );
  };
  return (
    <div className="space-y-2">
      {done.map(row)}
      {kept.length > 0 && (
        <section className="space-y-2 pt-2">
          <div>
            <p className="text-sm font-medium">{t('GatewayPage.distribution.keptTitle')}</p>
            <p className="text-xs text-muted-foreground">{t('GatewayPage.distribution.keptDescription')}</p>
          </div>
          {kept.map((step, i) => row(step, done.length + i))}
        </section>
      )}
    </div>
  );
}
