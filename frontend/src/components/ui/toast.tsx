// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState, useCallback, useEffect, useRef, createContext, useContext, ReactNode } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { CheckCircle, AlertCircle, AlertTriangle, Info, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { cn } from '../../lib/utils';
import { registerMutationErrorHandler } from '../../lib/toastBridge';
import { getApiErrorMessage } from '../../lib/api/client';

type ToastType = 'success' | 'error' | 'warning' | 'info';

interface Toast {
  id: string;
  title: string;
  description?: string;
  type: ToastType;
  duration?: number;
  action?: {
    label: string;
    onClick: () => void;
  };
}

/** A toast on screen. The same message again raises its count instead of adding a second one. */
interface ShownToast extends Toast {
  count: number;
  /** The id of the newest of them: only its timer closes the toast. */
  newest: string;
}

interface ToastContextValue {
  toasts: Toast[];
  addToast: (toast: Omit<Toast, 'id'>) => string;
  removeToast: (id: string) => void;
  clearAll: () => void;
}

const ToastContext = createContext<ToastContextValue | undefined>(undefined);

export function useToast() {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error('useToast must be used within a ToastProvider');
  }
  return context;
}

// Convenience hooks
export function useToastHelpers() {
  const { addToast } = useToast();
  
  return {
    success: (title: string, description?: string) => 
      addToast({ title, description, type: 'success' }),
    error: (title: string, description?: string) => 
      addToast({ title, description, type: 'error' }),
    warning: (title: string, description?: string) => 
      addToast({ title, description, type: 'warning' }),
    info: (title: string, description?: string) => 
      addToast({ title, description, type: 'info' }),
  };
}

const icons: Record<ToastType, typeof CheckCircle> = {
  success: CheckCircle,
  error: AlertCircle,
  warning: AlertTriangle,
  info: Info,
};

const styles: Record<ToastType, string> = {
  success: 'bg-success/10 border-success/30 text-success',
  error: 'bg-destructive/10 border-destructive/30 text-destructive',
  warning: 'bg-warning/10 border-warning/30 text-warning',
  info: 'bg-primary/10 border-primary/30 text-primary',
};

/** More than a few lines: nobody reads that in a few seconds (a failed change can list what to put back by hand). */
const isLong = (toast: Pick<Toast, 'description'>) => (toast.description?.length ?? 0) > 280;

const SHORTEST: Record<ToastType, number> = { success: 5000, info: 5000, warning: 6000, error: 8000 };

/**
 * How long a toast stays: at least the time it takes to read it, about 17 letters a second. Every message was taken
 * away after five seconds, also one of 250 letters. A Chinese character counts as three letters.
 */
export function readingTime({ title, description = '', type }: Pick<Toast, 'title' | 'description' | 'type'>): number {
  const text = title + description;
  const letters = text.length + 2 * (text.match(/[\u3400-\u9fff]/g)?.length ?? 0);
  return Math.max(SHORTEST[type], 2000 + letters * 60);
}

interface ToastItemProps {
  toast: ShownToast;
  onRemove: (id: string) => void;
}

function ToastItem({ toast, onRemove }: ToastItemProps) {
  const { t } = useTranslation('common');
  const Icon = icons[toast.type];
  // A11Y: error + warning toasts use
  // ``role="alert"`` (implicit ``aria-live="assertive"``) because the
  // user must be notified immediately, they often signal failed
  // actions the user is still committing to. Success + info use the
  // surrounding container's polite live region (no per-item role
  // needed, they'd compete with the container's announcement).
  const itemRole = toast.type === 'error' || toast.type === 'warning'
    ? 'alert'
    : 'status';

  return (
    <motion.div
      role={itemRole}
      layout
      initial={{ opacity: 0, y: 50, scale: 0.9 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={{ opacity: 0, y: 20, scale: 0.9 }}
      transition={{ duration: 0.2 }}
      className={cn(
        'flex items-start gap-3 p-4 rounded-lg border shadow-lg bg-background/95 backdrop-blur-sm min-w-[min(320px,calc(100vw-2rem))] max-w-[min(420px,calc(100vw-2rem))]',
        styles[toast.type]
      )}
    >
      <div className="shrink-0 mt-0.5" aria-hidden="true">
        <Icon className="h-5 w-5" />
      </div>
      <div className="flex-1 min-w-0">
        <p className="font-semibold text-foreground">
          {toast.title}
          {toast.count > 1 && <span className="ml-1.5 font-normal text-muted-foreground">×{toast.count}</span>}
        </p>
        {toast.description && (
          <p
            className="mt-1 max-h-[50vh] overflow-y-auto whitespace-pre-line break-words text-sm text-muted-foreground"
            {...(isLong(toast) ? { role: 'group', 'aria-label': toast.title, tabIndex: 0 } : {})}
          >
            {toast.description}
          </p>
        )}
        {toast.action && (
          <button
            onClick={toast.action.onClick}
            className="text-sm font-medium underline-offset-4 hover:underline mt-2"
          >
            {toast.action.label}
          </button>
        )}
      </div>
      <button
        type="button"
        onClick={() => onRemove(toast.id)}
        aria-label={t('Toast.dismiss')}
        className="-m-1 shrink-0 p-1 text-muted-foreground hover:text-foreground transition-colors rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
      >
        <X className="h-4 w-4" aria-hidden="true" />
      </button>
    </motion.div>
  );
}

// Bridges the non-React MutationCache global onError (queryClient.ts) into the
// React toast context. Renders nothing; registers a stable handler on mount so
// any mutation without its own onError still surfaces a uniform error toast.
function GlobalMutationErrorBridge() {
  const { addToast } = useToast();
  const { t } = useTranslation('common');
  useEffect(() => {
    registerMutationErrorHandler((error) => {
      addToast({
        title: t('Toast.errorTitle'),
        description: getApiErrorMessage(error),
        type: 'error',
      });
    });
    return () => registerMutationErrorHandler(null);
  }, [addToast, t]);
  return null;
}

interface ToastProviderProps {
  children: ReactNode;
}

export function ToastProvider({ children }: ToastProviderProps) {
  const { t } = useTranslation('common');
  const [toasts, setToasts] = useState<ShownToast[]>([]);
  const timers = useRef(new Set<ReturnType<typeof setTimeout>>());
  useEffect(() => {
    const running = timers.current;
    return () => running.forEach((timer) => clearTimeout(timer));
  }, []);

  const addToast = useCallback((toast: Omit<Toast, 'id'>) => {
    const id = Math.random().toString(36).substring(7);
    const isSame = (shown: ShownToast) => !toast.action && !shown.action && shown.type === toast.type
      && shown.title === toast.title && shown.description === toast.description;

    setToasts((prev) => prev.some(isSame)
      ? prev.map((shown) => (isSame(shown) ? { ...shown, newest: id, count: shown.count + 1 } : shown))
      : [...prev, { ...toast, id, newest: id, count: 1 }]);
    
    // Auto-dismiss, but not a long problem report: that one is closed by hand.
    if (!((toast.type === 'error' || toast.type === 'warning') && isLong(toast))) {
      const timer = setTimeout(() => {
        timers.current.delete(timer);
        setToasts((prev) => prev.filter((t) => t.newest !== id));
      }, toast.duration ?? readingTime(toast));
      timers.current.add(timer);
    }
    
    return id;
  }, []);

  const removeToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id && t.newest !== id));
  }, []);

  const clearAll = useCallback(() => {
    setToasts([]);
  }, []);

  return (
    <ToastContext.Provider value={{ toasts, addToast, removeToast, clearAll }}>
      <GlobalMutationErrorBridge />
      {children}
      {/* Toast Container, A11Y.
          ``role="region"`` + ``aria-label`` lets screen-reader users
          navigate to the toast area with a region-jump shortcut.
          ``aria-live="polite"`` ensures non-critical additions are
          announced without interrupting the user; individual error/
          warning ToastItems escalate to ``role="alert"`` for
          immediate announcement. ``aria-atomic="false"`` so newly
          mounted toasts are read incrementally, not as a re-read of
          every visible toast.
      */}
      <div
        role="region"
        aria-label={t('Toast.region')}
        aria-live="polite"
        aria-atomic="false"
        // From the bottom up, and scrolled when they do not all fit: the oldest used to leave the screen at the top.
        className="toast-stack fixed bottom-0 right-0 z-[9999] flex max-h-dvh flex-col-reverse gap-2 overflow-y-auto overflow-x-hidden p-4 pointer-events-none"
      >
        <AnimatePresence mode="popLayout">
          {[...toasts].reverse().map((toast) => (
            <div key={toast.id} className="pointer-events-auto">
              <ToastItem toast={toast} onRemove={removeToast} />
            </div>
          ))}
        </AnimatePresence>
      </div>
    </ToastContext.Provider>
  );
}

// Alias for App.tsx compatibility
export const Toaster = ToastProvider;
