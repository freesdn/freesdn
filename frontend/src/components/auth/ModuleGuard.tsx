// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Module Guard
 * 
 * Route guard component that checks whether a module is enabled
 * before rendering its content. Shows a "Module Disabled" page
 * if the module is not enabled for the current organization.
 */
import { type ReactNode } from 'react';
import { Navigate, useNavigate, Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import {
  Settings,
  ArrowLeft,
  ShieldOff,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { useModuleNames } from '@/lib/moduleNames';
import { useAuthStore } from '@/stores/authStore';
import { useModuleStore, type ModuleManifest } from '@/stores/moduleStore';

interface ModuleGuardProps {
  moduleId: string;
  children: ReactNode;
  /** If true, silently redirect to dashboard instead of showing disabled page */
  redirect?: boolean;
}

/**
 * Wraps module routes to enforce module enablement.
 * If the module is not enabled, shows a "Module Disabled" UI
 * with a link to Settings > Modules to enable it.
 */
export function ModuleGuard({ moduleId, children, redirect = false }: ModuleGuardProps) {
  const { isModuleEnabled, isLoaded, getModule } = useModuleStore();

  // Until module enablement is actually known (isLoaded), render children
  // optimistically so an enabled module never flashes a false "module not
  // enabled" while the org-enablement query is still resolving. enabledModules
  // is loaded fresh from the API each session (never persisted — see
  // moduleStore), and isLoaded only flips once that enablement has resolved
  // (see useModulesInit). The backend enforces a module an administrator has
  // explicitly DISABLED (app/modules/enablement.py, mounted on every module
  // router), so this optimistic render is UX-only for that case. A module
  // that was simply never enabled is not refused by the backend, so do not
  // treat this guard as the only thing standing between a user and data.
  if (!isLoaded) {
    return <>{children}</>;
  }

  const enabled = isModuleEnabled(moduleId);

  if (enabled) {
    return <>{children}</>;
  }

  if (redirect) {
    return <Navigate to="/" replace />;
  }

  const module = getModule(moduleId);
  return <ModuleDisabledPage moduleId={moduleId} module={module} />;
}

// ────────────────────────────────────────────────────────────
// Module Disabled Page
// ────────────────────────────────────────────────────────────

function ModuleDisabledPage({
  moduleId,
  module,
}: {
  moduleId: string;
  module?: ModuleManifest;
}) {
  const navigate = useNavigate();
  const { t } = useTranslation('common');
  const [named] = useModuleNames(module ? [module] : []);
  const maySeeSettings = useAuthStore((s) => !s.user || s.hasPermission('settings:read'));

  return (
    <div className="flex items-center justify-center min-h-[60vh]">
      <Card className="max-w-md w-full">
        <CardContent noOffset className="text-center space-y-6">
          {/* Icon */}
          <div className="flex justify-center">
            <div className="flex h-16 w-16 items-center justify-center rounded-2xl bg-muted">
              <ShieldOff className="h-8 w-8 text-muted-foreground" />
            </div>
          </div>

          {/* Title */}
          <div className="space-y-2">
            <h1 className="text-xl font-semibold">{t('ModuleGuard.title')}</h1>
            <p className="text-sm text-muted-foreground">
              {t('ModuleGuard.disabledMessage.before')}{' '}
              <span className="font-medium text-foreground">{named?.name || moduleId}</span>{' '}
              {t('ModuleGuard.disabledMessage.after')}
            </p>
            {module?.description && (
              <p className="text-xs text-muted-foreground mt-1">
                {module.description}
              </p>
            )}
          </div>

          {/* Actions */}
          <div className="flex flex-col gap-2">
            {maySeeSettings && (
              <Button asChild className="w-full"><Link to="/settings/modules">
                <Settings className="mr-2 h-4 w-4" />
                {t('ModuleGuard.actions.goToSettings')}
              </Link></Button>
            )}
            <Button
              variant="outline"
              onClick={() => navigate(-1)}
              className="w-full"
            >
              <ArrowLeft className="mr-2 h-4 w-4" />
              {t('ModuleGuard.actions.goBack')}
            </Button>
          </div>

          {/* Help text */}
          <p className="text-xs text-muted-foreground">
            {t('ModuleGuard.helpText')}
          </p>
        </CardContent>
      </Card>
    </div>
  );
}

export default ModuleGuard;
