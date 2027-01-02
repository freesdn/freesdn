// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate, Link } from 'react-router-dom';
import { useInfiniteQuery, useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Bell,
  User,
  Wifi,
  WifiOff,
  Settings,
  LogOut,
  Key,
  Shield,
  Mail,
  AlertCircle,
  Info,
  X,
  RefreshCw,
  Loader2,
  AlertTriangle,
  Search,
  Menu,
} from 'lucide-react';
import { connectNow } from '@/lib/serverReach';
import { useUIStore } from '../../stores';
import { useUIPaletteStore } from '../../stores/sidebarStore';
import { isMacPlatform } from '../../hooks/useGlobalShortcuts';
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
  TooltipProvider,
} from '../ui/tooltip';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '../ui/dropdown-menu';
import { Popover, PopoverContent, PopoverTrigger } from '../ui/popover';
import { ErrorState } from '../ui/empty-state';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '../ui/dialog';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { ThemeToggle } from '../ui/theme-toggle';
import { LanguageSwitcher } from '../ui/language-switcher';
import { PasswordRulesLeft } from '@/components/auth/PasswordRulesLeft';
import { endedByWrongProof, useSignInAgain } from '@/components/auth/useSignInAgain';
import { passwordRulesLeft } from '@/lib/passwordRules';
import { useAuthStore } from '../../stores/authStore';
import { api, notificationApi } from '../../lib/api';
import { SiteSelector } from './SiteSelector';
import { getApiErrorMessage } from '@/lib/api/errors';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { cn } from '@/lib/utils';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { notificationCategoryText, statusText } from '@/lib/statusText';

// NOTE: The backend returns these field names, ``body`` (not ``message``),
// ``read`` (not ``is_read``), no ``icon``. The shared
// ``InAppNotification`` type in ``lib/api/types.ts`` was historically
// wrong (modeled on an early frontend-only schema). We use a local
// interface here so TopBar matches what the BE actually sends. When
// the shared type is fixed in a follow-up, this can be removed.
interface BellNotification {
  id: string;
  title: string;
  body: string;
  category: string;
  severity: string;
  action_url?: string | null;
  read: boolean;
  created_at: string;
}

interface TopBarProps {
  connectionStatus: 'online' | 'offline' | 'connecting';
}

// Severity to icon mapping (semantic tokens). The server sends info, warning, error and critical; the others come
// from older rows.
const getSeverityIcon = (severity: string) => {
  switch (severity) {
    case 'critical':
    case 'error':
    case 'high':
      return <AlertCircle className="h-4 w-4 text-destructive" />;
    case 'warning':
    case 'medium':
      return <AlertTriangle className="h-4 w-4 text-warning" />;
    case 'info':
    case 'low':
      return <Info className="h-4 w-4 text-info" />;
    default:
      return <Info className="h-4 w-4 text-muted-foreground" />;
  }
};

// Severity to dot color (semantic tokens)
const getSeverityBadgeColor = (severity: string) => {
  switch (severity) {
    case 'critical':
      return 'bg-destructive';
    case 'error':
    case 'high':
      return 'bg-destructive/80';
    case 'warning':
    case 'medium':
      return 'bg-warning';
    case 'info':
    case 'low':
      return 'bg-info';
    default:
      return 'bg-muted-foreground';
  }
};

export function TopBar({ connectionStatus }: TopBarProps) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('common');
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { user, logout, hasPermission } = useAuthStore();
  const signInAgain = useSignInAgain();
  // Without it only the account page of the settings opens.
  const maySeeSettings = hasPermission('settings:read');
  const toggleSidebarMobile = useUIStore((s) => s.toggleSidebarMobile);
  const openCommandPalette = useUIPaletteStore((s) => s.toggleCommandPalette);
  const [showNotifications, setShowNotifications] = useState(false);
  const [showProfileDialog, setShowProfileDialog] = useState(false);
  const [showChangeEmailDialog, setShowChangeEmailDialog] = useState(false);
  const [showChangePasswordDialog, setShowChangePasswordDialog] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  
  // Form states
  const [newEmail, setNewEmail] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  // The server lets only these change a user's email, their own included.
  const canChangeEmail = Boolean(
    user?.is_superuser || user?.is_org_admin || user?.permissions?.includes('user:update'),
  );

  // Active vs Archive (dismissed) toggle. Backend interprets
  // ``include_dismissed`` as the Archive filter.
  const [showArchive, setShowArchive] = useState(false);
  const tabsId = useId();
  const pageSize = 20;

  // Fetch in-app notifications. "Load more" adds the next page below the ones already shown.
  const {
    data: notificationPages,
    isError: notificationsFailed,
    error: notificationsError,
    refetch: refetchNotifications,
    hasNextPage,
    fetchNextPage,
    isFetchingNextPage,
  } = useInfiniteQuery({
    queryKey: ['in-app-notifications', showArchive],
    queryFn: async ({ pageParam }) => {
      const response = await notificationApi.getInAppNotifications(
        false,
        pageSize,
        pageParam,
        showArchive,
      );
      return response.data;
    },
    initialPageParam: 0,
    getNextPageParam: (last, all) => {
      const loaded = all.reduce((n, page) => n + page.items.length, 0);
      return last.items.length > 0 && loaded < last.total ? loaded : undefined;
    },
    refetchInterval: 30000, // Refetch every 30 seconds
    enabled: !!user,
  });

  // Fetch unread count
  const { data: unreadCountData } = useQuery({
    queryKey: ['notification-unread-count'],
    queryFn: async () => {
      const response = await notificationApi.getUnreadCount();
      return response.data;
    },
    refetchInterval: 10000, // Refetch every 10 seconds
    enabled: !!user,
  });

  // Cast to local BE-correct schema (see ``BellNotification`` comment).
  // A new one moves the others down a place, so a page can repeat a row of the page before it.
  const notifications = useMemo<BellNotification[]>(() => {
    const rows = (notificationPages?.pages ?? []).flatMap((page) => page.items) as unknown as BellNotification[];
    return [...new Map(rows.map((row) => [row.id, row])).values()];
  }, [notificationPages]);
  // Prefer the envelope's unread_count (returned by the same query) so
  // we stay in sync after mark-all-read without waiting for the
  // separate badge query to refetch. Fall back to the dedicated badge
  // query when the envelope is still loading.
  const unreadCount =
    notificationPages?.pages[0]?.unread_count ?? unreadCountData?.total ?? 0;

  // Mark notifications as read/dismissed
  const markMutation = useMutation({
    mutationFn: async ({ ids, action }: { ids: string[]; action: 'read' | 'dismiss' }) => {
      const response = await notificationApi.markNotifications(ids, action);
      return response.data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['in-app-notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notification-unread-count'] });
    },
  });

  // Mark all as read
  const markAllReadMutation = useMutation({
    mutationFn: async () => {
      const response = await notificationApi.markAllAsRead();
      return response.data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['in-app-notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notification-unread-count'] });
    },
  });

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const markAsRead = useCallback((id: string) => {
    markMutation.mutate({ ids: [id], action: 'read' });
  }, [markMutation]);

  const markAllAsRead = useCallback(() => {
    markAllReadMutation.mutate();
  }, [markAllReadMutation]);

  const dismissNotification = useCallback((id: string) => {
    markMutation.mutate({ ids: [id], action: 'dismiss' });
  }, [markMutation]);

  // "Clear all" means all, also those not loaded here. The server has no call for that and takes 200 at a time.
  const clearAllMutation = useMutation({
    mutationFn: async () => {
      // The reply counts every id it was given, dismissed or not, so only a shorter list shows that it worked.
      for (let left = Infinity; ;) {
        const { data } = await notificationApi.getInAppNotifications(false, 200, 0, false);
        if (data.items.length === 0 || data.total >= left) return;
        left = data.total;
        await notificationApi.markNotifications(data.items.map((n) => n.id), 'dismiss');
      }
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['in-app-notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notification-unread-count'] });
    },
  });

  const handleChangeEmail = async () => {
    if (!newEmail) {
      setError(t('TopBar.errors.enterNewEmail'));
      return;
    }
    
    setIsLoading(true);
    setError(null);
    
    try {
      await api.patch(`/users/${user?.id}`, { email: newEmail });
      setSuccess(t('TopBar.success.emailUpdated'));
      setNewEmail('');
      // The server has ended every session of this account, this one included.
      setTimeout(() => void handleLogout(), 2000);
    } catch (err: unknown) {
      const axiosErr = err as import('axios').AxiosError<{ detail?: string }>;
      setError(getApiErrorMessage(axiosErr, t('TopBar.errors.updateEmailFailed')));
    } finally {
      setIsLoading(false);
    }
  };

  const handleChangePassword = async () => {
    if (!currentPassword || !newPassword || !confirmPassword) {
      setError(t('TopBar.errors.fillAllFields'));
      return;
    }

    if (newPassword !== confirmPassword) {
      setError(t('TopBar.errors.passwordsDoNotMatch'));
      return;
    }

    if (passwordRulesLeft(newPassword).length > 0) {
      setError(t('UserProfile.passwordRules.notMet'));
      return;
    }
    
    setIsLoading(true);
    setError(null);
    
    try {
      await api.post('/auth/password', {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setSuccess(t('TopBar.success.passwordChanged'));
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      // The server has ended every session of this account, this one included.
      setTimeout(() => void handleLogout(), 2000);
    } catch (err: unknown) {
      if (await endedByWrongProof(err)) return signInAgain('tooManyWrong');
      setError(getApiErrorMessage(err, t('TopBar.errors.changePasswordFailed')));
    } finally {
      setIsLoading(false);
    }
  };

  const getNotificationIcon = (notification: BellNotification) => {
    // NOTE: BE schema has no ``icon`` field; we infer the icon purely
    // from severity. The previous code branched on ``notification.icon``
    // which was always undefined.
    return getSeverityIcon(notification.severity);
  };

  const formatTimeAgo = (dateString: string) => {
    const date = new Date(dateString);
    const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
    if (seconds < 60) return t('TopBar.time.justNow');
    if (seconds < 3600) return t('TopBar.time.minutesAgo', { n: Math.floor(seconds / 60) });
    if (seconds < 86400) return t('TopBar.time.hoursAgo', { n: Math.floor(seconds / 3600) });
    return t('TopBar.time.daysAgo', { n: Math.floor(seconds / 86400) });
  };

  const resetDialogState = () => {
    setError(null);
    setSuccess(null);
    setNewEmail('');
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
  };

  return (
    <header className="h-16 border-b border-border bg-background/95 backdrop-blur-sm sticky top-0 z-30">
      <div className="flex h-full items-center justify-between gap-2 sm:gap-4 px-3 sm:px-6">
        {/* Left: Mobile hamburger + Site selector. min-w-0 lets the site name truncate so the actions on the right
            always fit (at 320px the user menu ended 7px off screen and the page scrolled sideways). */}
        <div className="flex min-w-0 items-center gap-2">
          <button
            onClick={toggleSidebarMobile}
            className="lg:hidden inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-lg text-muted-foreground hover:text-foreground hover:bg-secondary transition-all"
            aria-label={t('TopBar.aria.openMenu')}
          >
            <Menu className="h-5 w-5" />
          </button>
          <SiteSelector />
        </div>

        {/* Center: Global search trigger (⌘K / Ctrl+K) */}
        <div className="flex-1 max-w-md hidden md:block">
          <button
            type="button"
            onClick={openCommandPalette}
            className="w-full h-9 px-3 inline-flex items-center gap-2 rounded-md border border-border bg-muted/50 text-sm text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
            aria-label={t('TopBar.aria.openCommandPalette')}
          >
            <Search className="h-3.5 w-3.5 flex-shrink-0" />
            <span className="flex-1 text-left truncate">{t('TopBar.search.placeholder')}</span>
            <kbd className="inline-flex items-center gap-0.5 h-5 px-1.5 rounded border border-border bg-background font-mono text-[10px] font-medium shrink-0">
              {isMacPlatform ? '⌘ K' : 'Ctrl K'}
            </kbd>
          </button>
        </div>

        {/* Right side actions */}
        <div className="flex shrink-0 items-center gap-1 sm:gap-3">
          {/* Connection Status · hidden on the smallest screens to free up gutter */}
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  className={`hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg border transition-colors ${
                    connectionStatus === 'online'
                      ? 'bg-success/10 border-success/30 text-success'
                      : connectionStatus === 'connecting'
                      ? 'bg-warning/10 border-warning/30 text-warning'
                      : 'bg-destructive/10 border-destructive/30 text-destructive'
                  }`}
                  onClick={() => {
                    // Not a reload: with the server away that ends on the browser's error page.
                    if (connectionStatus === 'offline') void connectNow();
                  }}
                  aria-label={t('TopBar.connection.statusAria', {
                    status: t(`TopBar.connection.${connectionStatus}`),
                  })}
                >
                  {connectionStatus === 'online' ? (
                    <Wifi className="h-4 w-4" />
                  ) : connectionStatus === 'connecting' ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <WifiOff className="h-4 w-4" />
                  )}
                  <span className="text-xs font-medium">
                    {connectionStatus === 'online' && t('TopBar.connection.connected')}
                    {connectionStatus === 'offline' && t('TopBar.connection.disconnected')}
                    {connectionStatus === 'connecting' && t('TopBar.connection.connectingLabel')}
                  </span>
                  {connectionStatus === 'offline' && (
                    <RefreshCw className="h-3 w-3 ml-1" />
                  )}
                </button>
              </TooltipTrigger>
              <TooltipContent side="bottom">
                {connectionStatus === 'online'
                  ? t('TopBar.connection.tooltipOnline')
                  : connectionStatus === 'connecting'
                  ? t('TopBar.connection.tooltipConnecting')
                  : t('TopBar.connection.tooltipOffline')}
              </TooltipContent>
            </Tooltip>
          </TooltipProvider>

          {/* Language Switcher */}
          <LanguageSwitcher />

          {/* Theme Toggle */}
          <ThemeToggle variant="icon" />

          {/* Camera Event Alerts · consolidated into main notification bell */}

          {/* Notifications */}
          <Popover open={showNotifications} onOpenChange={setShowNotifications}>
            <PopoverTrigger asChild>
              <button
                className="relative p-2 rounded-lg text-muted-foreground hover:text-foreground hover:bg-secondary transition-all"
                aria-label={unreadCount > 0 ? t('TopBar.notifications.ariaWithCount', { n: unreadCount }) : t('TopBar.notifications.title')}
              >
                <Bell className="h-5 w-5" />
                {unreadCount > 0 && (
                  <span className="absolute top-1 right-1 flex h-4 w-4 items-center justify-center rounded-full bg-destructive text-[9px] font-semibold text-destructive-foreground">
                    {unreadCount > 9 ? '9+' : unreadCount}
                  </span>
                )}
              </button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80" aria-label={t('TopBar.notifications.title')}>
              <div className="flex items-center justify-between px-3 py-2 border-b">
                <span className="font-semibold">{t('TopBar.notifications.title')}</span>
                {notifications.length > 0 && !showArchive && (
                  <div className="flex items-center gap-2">
                    <button
                      onClick={markAllAsRead}
                      className="py-1 text-xs text-muted-foreground hover:text-foreground"
                    >
                      {t('TopBar.notifications.markAllRead')}
                    </button>
                    <button
                      onClick={() => clearAllMutation.mutate()}
                      disabled={clearAllMutation.isPending}
                      className="py-1 text-xs text-muted-foreground hover:text-destructive disabled:opacity-50"
                    >
                      {t('TopBar.notifications.clearAll')}
                    </button>
                  </div>
                )}
              </div>
              {/* Active / Archive tab toggle */}
              <div
                role="tablist"
                aria-label={t('TopBar.notifications.title')}
                className="flex border-b text-xs"
                onKeyDown={(e) => {
                  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
                  e.preventDefault();
                  // Two tabs: an arrow in either direction goes to the other one.
                  const archive = e.key === 'Home' ? false : e.key === 'End' ? true : !showArchive;
                  setShowArchive(archive);
                  e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]')[Number(archive)].focus();
                }}
              >
                {[false, true].map((archive) => (
                  <button
                    key={String(archive)}
                    type="button"
                    role="tab"
                    id={`${tabsId}-${archive}`}
                    aria-controls={`${tabsId}-list`}
                    aria-selected={showArchive === archive}
                    tabIndex={showArchive === archive ? 0 : -1}
                    className={`flex-1 px-3 py-2 transition-colors ${
                      showArchive === archive
                        ? 'border-b-2 border-primary text-foreground font-medium'
                        : 'text-muted-foreground hover:text-foreground'
                    }`}
                    onClick={() => setShowArchive(archive)}
                  >
                    {archive ? t('TopBar.notifications.tabArchive') : t('TopBar.notifications.tabActive')}
                  </button>
                ))}
              </div>
              <div role="tabpanel" id={`${tabsId}-list`} aria-labelledby={`${tabsId}-${showArchive}`} className="max-h-[min(20rem,calc(var(--radix-popover-content-available-height,30rem)-6rem-var(--demo-banner,0px)))] overflow-y-auto">
                {!notificationPages ? (
                  notificationsFailed ? (
                    <ErrorState
                      variant="compact"
                      error={notificationsError}
                      onRetry={() => void refetchNotifications()}
                    />
                  ) : (
                    <p role="status" className="py-8 text-center text-sm text-muted-foreground">{t('loading')}</p>
                  )
                ) : notifications.length === 0 ? (
                  <div className="py-8 text-center text-muted-foreground">
                    <Bell className="h-8 w-8 mx-auto mb-2 opacity-50" />
                    <p className="text-sm">
                      {showArchive ? t('TopBar.notifications.emptyArchive') : t('TopBar.notifications.empty')}
                    </p>
                  </div>
                ) : (
                  notifications.map((notification: BellNotification) => (
                    <div
                      key={notification.id}
                      className={cn(`px-3 py-3 border-b last:border-b-0 hover:bg-muted/50 transition-colors cursor-pointer ${
                        !notification.read ? 'bg-primary/5' : ''
                      }`, PRESSABLE_FOCUS)}
                      onClick={() => {
                        if (!notification.read) {
                          markAsRead(notification.id);
                        }
                        if (notification.action_url) {
                          navigate(notification.action_url);
                          setShowNotifications(false);
                        }
                      }} {...pressable(() => {
                        if (!notification.read) {
                          markAsRead(notification.id);
                        }
                        if (notification.action_url) {
                          navigate(notification.action_url);
                          setShowNotifications(false);
                        }
                      }, { role: 'group', label: notification.title })}
                    >
                      <div className="flex items-start gap-3">
                        <div className="mt-0.5">
                          {getNotificationIcon(notification)}
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-start justify-between gap-2">
                            {/* min-w-0: a long title pushed the dismiss button out of the list. */}
                            <div className="flex min-w-0 items-center gap-2">
                              <p title={notification.title} className="min-w-0 text-sm font-medium break-words line-clamp-2">
                                {notification.title}
                              </p>
                              <span className={`w-1.5 h-1.5 shrink-0 rounded-full ${getSeverityBadgeColor(notification.severity)}`} />
                              {/* The dots and the icon say this by colour alone. */}
                              <span className="sr-only">
                                {statusText(t, notification.severity)}
                                {!notification.read && `, ${t('TopBar.notifications.unread')}`}
                              </span>
                            </div>
                            {/* Archive items are already dismissed, hide
                                the X to avoid a no-op click. */}
                            {!showArchive && (
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  dismissNotification(notification.id);
                                }}
                                className="-m-1.5 shrink-0 p-1.5 text-muted-foreground hover:text-foreground"
                                aria-label={t('TopBar.notifications.dismissAria', { title: notification.title })}
                              >
                                <X className="h-3 w-3" />
                              </button>
                            )}
                          </div>
                          <p className="text-xs text-muted-foreground mt-0.5 line-clamp-3 break-words">
                            {notification.body}
                          </p>
                          <div className="flex items-center gap-2 mt-1">
                            <p className="text-[10px] text-muted-foreground">
                              {formatTimeAgo(notification.created_at)}
                            </p>
                            {notification.category && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                                {notificationCategoryText(t, notification.category)}
                              </span>
                            )}
                          </div>
                        </div>
                        {!notification.read && (
                          <div className="w-2 h-2 rounded-full bg-primary mt-1.5" />
                        )}
                      </div>
                    </div>
                  ))
                )}
                {hasNextPage && (
                  <button
                    type="button"
                    onClick={() => { if (!isFetchingNextPage) void fetchNextPage(); }}
                    aria-busy={isFetchingNextPage || undefined}
                    className="w-full py-2 text-xs text-muted-foreground hover:text-foreground hover:bg-muted/50 transition-colors border-t aria-busy:opacity-50"
                  >
                    {t('TopBar.notifications.loadMore')}
                  </button>
                )}
              </div>
            </PopoverContent>
          </Popover>

          {/* User Menu */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                className="flex items-center gap-2 p-1.5 rounded-lg hover:bg-secondary transition-all"
                aria-label={t('TopBar.userMenu.ariaLabel')}
              >
                <div className="h-8 w-8 rounded-full bg-gradient-to-br from-primary to-primary/80 flex items-center justify-center">
                  <span className="text-xs font-semibold text-primary-foreground">
                    {user?.first_name?.[0]?.toUpperCase() || user?.email?.[0]?.toUpperCase() || 'U'}
                  </span>
                </div>
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              <DropdownMenuLabel>
                <div className="flex flex-col space-y-1">
                  <p className="text-sm font-medium">
                    {user?.first_name} {user?.last_name}
                  </p>
                  <p title={user?.email} className="text-xs text-muted-foreground truncate">
                    {user?.email}
                  </p>
                </div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => { resetDialogState(); setShowProfileDialog(true); }}>
                <User className="mr-2 h-4 w-4" />
                <span>{t('TopBar.userMenu.profile')}</span>
              </DropdownMenuItem>
              {/* An account that signs in only through SSO has no password here. */}
              {user?.has_local_password !== false && (
                <DropdownMenuItem onClick={() => { resetDialogState(); setShowChangePasswordDialog(true); }}>
                  <Key className="mr-2 h-4 w-4" />
                  <span>{t('TopBar.userMenu.changePassword')}</span>
                </DropdownMenuItem>
              )}
              <DropdownMenuItem onClick={() => navigate(maySeeSettings ? '/settings' : '/settings/security')}>
                <Settings className="mr-2 h-4 w-4" />
                <span>{t('TopBar.userMenu.settings')}</span>
              </DropdownMenuItem>
              {user?.is_superuser && (
                <DropdownMenuItem onClick={() => navigate('/security')}>
                  <Shield className="mr-2 h-4 w-4" />
                  <span>{t('TopBar.userMenu.security')}</span>
                </DropdownMenuItem>
              )}
              <DropdownMenuSeparator />
              <DropdownMenuItem 
                onClick={handleLogout}
                className="text-destructive focus:text-destructive"
              >
                <LogOut className="mr-2 h-4 w-4" />
                <span>{t('TopBar.userMenu.logout')}</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Profile Dialog */}
      <Dialog open={showProfileDialog} onOpenChange={(open) => { setShowProfileDialog(open); if (!open) resetDialogState(); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('TopBar.profileDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('TopBar.profileDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-4">
            <div className="flex items-center justify-center">
              <div className="h-20 w-20 rounded-full bg-gradient-to-br from-primary to-primary/80 flex items-center justify-center">
                <span className="text-2xl font-bold text-primary-foreground">
                  {user?.first_name?.[0]?.toUpperCase()}{user?.last_name?.[0]?.toUpperCase()}
                </span>
              </div>
            </div>
            <div className="space-y-2">
              <Label>{t('TopBar.profileDialog.fullName')}</Label>
              <Input aria-label={t('TopBar.profileDialog.fullName')} value={`${user?.first_name || ''} ${user?.last_name || ''}`} disabled />
            </div>
            <div className="space-y-2">
              <Label>{t('TopBar.profileDialog.email')}</Label>
              <div className="flex gap-2">
                <Input aria-label={t('TopBar.profileDialog.email')} value={user?.email || ''} disabled className="flex-1" />
                {canChangeEmail && (
                  <Button variant="outline" size="sm" onClick={() => { setShowProfileDialog(false); setShowChangeEmailDialog(true); }}>
                    {t('TopBar.profileDialog.change')}
                  </Button>
                )}
              </div>
            </div>
            <div className="space-y-2">
              <Label>{t('TopBar.profileDialog.role')}</Label>
              <Input aria-label={t('TopBar.profileDialog.role')}
                value={user?.is_superuser ? t('TopBar.roles.superAdmin') : user?.is_org_admin ? t('TopBar.roles.orgAdmin') : t('TopBar.roles.user')}
                disabled
              />
            </div>
            <div className="space-y-2">
              <Label>{t('TopBar.profileDialog.mfaStatus')}</Label>
              <div className="flex items-center gap-2">
                <Input aria-label={t('TopBar.profileDialog.mfaStatus')}
                  value={user?.mfa_enabled ? t('TopBar.profileDialog.enabled') : t('TopBar.profileDialog.disabled')}
                  disabled
                  className="flex-1"
                />
                <Button asChild variant="outline" size="sm"><Link to="/settings/security" onClick={() => setShowProfileDialog(false)}>
                  {user?.mfa_enabled ? t('TopBar.profileDialog.manage') : t('TopBar.profileDialog.enable')}
                </Link></Button>
              </div>
            </div>
          </div>
          <DialogFooter className="flex-col sm:flex-row gap-2">
            <Button variant="outline" onClick={() => setShowProfileDialog(false)} className="w-full sm:w-auto">
              {t('TopBar.actions.close')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Change Email Dialog */}
      <Dialog open={showChangeEmailDialog} onOpenChange={(open) => { setShowChangeEmailDialog(open); if (!open) resetDialogState(); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('TopBar.emailDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('TopBar.emailDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleChangeEmail(); }}>
          <div className="space-y-4 py-4">
            {error && (
              <div role="alert" className="bg-destructive/10 text-destructive px-3 py-2 rounded-md text-sm">
                {error}
              </div>
            )}
            {success && (
              <div className="bg-success/10 text-success px-3 py-2 rounded-md text-sm">
                {success}
              </div>
            )}
            <div className="space-y-2">
              <Label>{t('TopBar.emailDialog.currentEmail')}</Label>
              <Input aria-label={t('TopBar.emailDialog.currentEmail')} value={user?.email || ''} disabled />
            </div>
            <div className="space-y-2">
              <Label htmlFor="newEmail">{t('TopBar.emailDialog.newEmail')}</Label>
              <Input
                id="newEmail"
                autoComplete="email"
                type="email"
                placeholder={t('TopBar.emailDialog.newEmailPlaceholder')}
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowChangeEmailDialog(false)}>
              {t('TopBar.actions.cancel')}
            </Button>
            <Button type="submit" disabled={isLoading}>
              {isLoading ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Mail className="mr-2 h-4 w-4" />}
              {t('TopBar.emailDialog.submit')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Change Password Dialog */}
      <Dialog open={showChangePasswordDialog} onOpenChange={(open) => { setShowChangePasswordDialog(open); if (!open) resetDialogState(); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('TopBar.passwordDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('TopBar.passwordDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleChangePassword(); }}>
          <div className="space-y-4 py-4">
            {error && (
              <div role="alert" className="bg-destructive/10 text-destructive px-3 py-2 rounded-md text-sm">
                {error}
              </div>
            )}
            {success && (
              <div className="bg-success/10 text-success px-3 py-2 rounded-md text-sm">
                {success}
              </div>
            )}
            <div className="space-y-2">
              <Label htmlFor="currentPassword">{t('TopBar.passwordDialog.currentPassword')}</Label>
              <Input 
                id="currentPassword"
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="newPassword">{t('TopBar.passwordDialog.newPassword')}</Label>
              <Input 
                id="newPassword"
                type="password"
                autoComplete="new-password"
                aria-describedby={newPassword ? 'newPasswordRules' : undefined}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
              <PasswordRulesLeft id="newPasswordRules" password={newPassword} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="confirmPassword">{t('TopBar.passwordDialog.confirmPassword')}</Label>
              <Input 
                id="confirmPassword"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowChangePasswordDialog(false)}>
              {t('TopBar.actions.cancel')}
            </Button>
            <Button type="submit" disabled={isLoading}>
              {isLoading ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Key className="mr-2 h-4 w-4" />}
              {t('TopBar.passwordDialog.submit')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </header>
  );
}
