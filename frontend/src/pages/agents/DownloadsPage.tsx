// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { motion } from 'framer-motion';
import {
  Download,
  Monitor,
  Terminal,
  Apple,
  Package,
  Shield,
  Wifi,
  HardDrive,
  ChevronDown,
  ChevronUp,
  Info,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { StatusBadge } from '@/components/ui/status-indicator';
import { InlineErrorBanner } from '@/components/ui/empty-state';
import {
  Alert,
  AlertDescription,
  AlertTitle,
} from '@/components/ui/alert';
import {
  agentDownloadsApi,
  sitePickerQuery,
  type PlatformInstallInfo,
  type Site,
} from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { AgentHttpsNote } from '@/components/agent/AgentRegisterCommands';
import { AGENT_PLATFORMS, installCommands } from '@/components/agent/installCommands';
import { getApiErrorMessage } from '@/lib/api/errors';
import { safeExternalUrl } from '@/lib/utils';
import { formatBytes as formatByteSize } from '@/lib/bytes';

// Detect user OS
function detectOS(): string {
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes('win')) return 'windows';
  if (ua.includes('mac')) return 'macos';
  if (ua.includes('linux')) return 'linux';
  return 'windows';
}

// Format file size
function formatSize(bytes: number): string {
  return formatByteSize(bytes, { fixed: true });
}

// Platform icon mapping
function PlatformIcon({ platform, className }: { platform: string; className?: string }) {
  switch (platform) {
    case 'windows':
      return <Monitor className={className} />;
    case 'linux':
      return <Terminal className={className} />;
    case 'macos':
      return <Apple className={className} />;
    default:
      return <HardDrive className={className} />;
  }
}

// Install instructions component
function InstallInstructions({ commands }: { commands: string[] }) {
  const { t } = useTranslation('agents');
  return (
    <div className="relative group">
      <pre className="on-dark bg-zinc-950 text-zinc-300 rounded-lg p-4 text-sm overflow-x-auto font-mono leading-relaxed">
        {commands.map((cmd, i) => (
          <div key={i} className={cmd.startsWith('#') ? 'whitespace-pre-wrap pr-8 text-zinc-400' : ''}>
            {cmd.startsWith('#') ? cmd : <><span className="text-green-400">$</span> {cmd}</>}
          </div>
        ))}
      </pre>
      <div className="absolute top-2 right-2 opacity-0 group-hover:opacity-100 focus-within:opacity-100 pointer-coarse:opacity-100 transition-opacity">
        {/* The block is always dark, so the icon colours are fixed light tones. */}
        <CopyButton
          value={commands.filter(c => !c.startsWith('#')).join('\n')}
          aria-label={t('DownloadsPage.copy.copy')}
          className="h-7 w-7 text-zinc-400 hover:bg-white/10 hover:text-zinc-100 data-[copy-state=copied]:text-success data-[copy-state=failed]:text-destructive"
        />
      </div>
    </div>
  );
}

// Platform download card
function PlatformCard({
  info,
  siteId,
  isDetected,
  releasesUnknown = false,
}: {
  info: PlatformInstallInfo;
  /** The site the agent will be at; the commands need it. */
  siteId: string;
  isDetected: boolean;
  /** The release list could not be read: the card cannot say no release exists. */
  releasesUnknown?: boolean;
}) {
  const { t } = useTranslation('agents');
  const [expanded, setExpanded] = useState(isDetected);
  const hasDaemon = info.daemon !== null;
  const hasDesktop = info.desktop !== null;
  const hasAny = hasDaemon || hasDesktop;
  // Built here for the platforms we know: the server's own list has a placeholder address and no site.
  const platform = AGENT_PLATFORMS.find((p) => p.id === info.platform)?.id;
  const commands = platform
    ? installCommands(platform, { siteId: siteId || t('DownloadsPage.site.placeholderId') }, t)
    : info.install_commands;
  // Every platform has the same buttons, so each names its platform.
  const named = (action: string) => t('rowAction', { action, name: info.display_name });
  const files = [
    { release: info.daemon, label: t('DownloadsPage.buttons.daemonAgent') },
    { release: info.desktop, label: t('DownloadsPage.buttons.desktopApp') },
  ];

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
    >
      <Card className={`relative overflow-hidden ${isDetected ? 'ring-2 ring-primary' : ''}`}>
        {isDetected && (
          <div className="absolute top-0 left-0 right-0 h-1 bg-primary" />
        )}
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className={`p-2.5 rounded-lg ${isDetected ? 'bg-primary/10' : 'bg-muted'}`}>
                <PlatformIcon platform={info.platform} className={`w-5 h-5 ${isDetected ? 'text-primary' : 'text-muted-foreground'}`} />
              </div>
              <div>
                <CardTitle className="text-lg flex items-center gap-2">
                  {info.display_name}
                  {isDetected && (
                    <StatusBadge variant="success" hideIcon size="sm">{t('DownloadsPage.yourOs')}</StatusBadge>
                  )}
                </CardTitle>
                <CardDescription>
                  {hasDaemon && hasDesktop
                    ? t('DownloadsPage.availability.both')
                    : hasDaemon
                    ? t('DownloadsPage.availability.daemon')
                    : hasDesktop
                    ? t('DownloadsPage.availability.desktop')
                    : releasesUnknown
                    ? t('common:StatsGrid.unavailable')
                    : t('DownloadsPage.availability.none')}
                </CardDescription>
              </div>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {/* Download buttons */}
          <div className="flex flex-wrap gap-3">
            {hasDaemon && info.daemon && safeExternalUrl(info.daemon.download_url) && (
              <Button asChild size="lg" className="gap-2"><a href={safeExternalUrl(info.daemon.download_url)!} download aria-label={named(`${t('DownloadsPage.buttons.daemonAgent')} v${info.daemon.version}`)}>
                  <Download className="w-4 h-4" />
                  {t('DownloadsPage.buttons.daemonAgent')}
                  <Badge variant="secondary" className="ml-1 text-xs">
                    v{info.daemon.version}
                  </Badge>
                </a></Button>
            )}
            {hasDesktop && info.desktop && safeExternalUrl(info.desktop.download_url) && (
              <Button asChild variant="outline" size="lg" className="gap-2"><a href={safeExternalUrl(info.desktop.download_url)!} download aria-label={named(`${t('DownloadsPage.buttons.desktopApp')} v${info.desktop.version}`)}>
                  <Download className="w-4 h-4" />
                  {t('DownloadsPage.buttons.desktopApp')}
                  <Badge variant="secondary" className="ml-1 text-xs">
                    v{info.desktop.version}
                  </Badge>
                </a></Button>
            )}
            {!hasAny && !releasesUnknown && (
              <Button variant="outline" size="lg" disabled className="gap-2">
                <Package className="w-4 h-4" />
                {t('DownloadsPage.buttons.comingSoon')}
              </Button>
            )}
          </div>

          {/* File info */}
          {files.map(({ release, label }) => release && (
            <div key={label} className="flex min-w-0 flex-wrap items-center gap-x-4 text-xs text-muted-foreground">
              {hasDaemon && hasDesktop && <span>{label}</span>}
              <span>{formatSize(release.file_size)}</span>
              {/* The whole checksum is copyable: checking a download needs all 64 characters, not the first 16. */}
              <span className="flex min-w-0 items-center gap-1">
                <span className="font-mono truncate max-w-[200px]" title={release.checksum_sha256}>
                  SHA-256: {release.checksum_sha256}
                </span>
                <CopyButton value={release.checksum_sha256} className="h-6 w-6 shrink-0" aria-label={named(`${t('DownloadsPage.copyChecksum')}, ${label}`)} />
              </span>
            </div>
          ))}

          {/* Install instructions (expandable) */}
          {commands.length > 0 && (
            <div>
              <button
                aria-expanded={expanded}
                aria-label={named(t('DownloadsPage.installInstructions'))}
                onClick={() => setExpanded(!expanded)}
                className="flex min-h-6 items-center gap-1.5 text-sm font-medium text-muted-foreground hover:text-foreground transition-colors"
              >
                {expanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                {t('DownloadsPage.installInstructions')}
              </button>
              {expanded && (
                <div className="mt-3">
                  <InstallInstructions commands={commands} />
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </motion.div>
  );
}

// Main Downloads Page
export function DownloadsPage() {
  const { t } = useTranslation('agents');
  const detectedOS = detectOS();

  const { data, isLoading, isError, error, isFetching, refetch } = useQuery({
    queryKey: ['agent-downloads-page'],
    queryFn: async () => {
      const resp = await agentDownloadsApi.getPageData();
      return resp.data;
    },
  });

  // Sort platforms: detected OS first (spread to avoid mutating React Query cache)
  const sortedPlatforms = [...(data?.platforms ?? [])].sort((a, b) => {
    if (a.platform === detectedOS) return -1;
    if (b.platform === detectedOS) return 1;
    return 0;
  });

  // An agent registers for one site: the one picked here, else the page's own, else the only one there is.
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const [pickedSiteId, setPickedSiteId] = useState('');
  const { data: sitesData, isError: sitesError } = useQuery(sitePickerQuery);
  const sites = sitesData?.items ?? [];
  const siteId = pickedSiteId || selectedSiteId || (sites.length === 1 ? sites[0].id : '');

  // If no releases exist yet, show all platforms with empty state
  const allPlatforms: PlatformInstallInfo[] = sortedPlatforms.length > 0
    ? sortedPlatforms
    : [
        {
          platform: 'windows',
          display_name: 'Windows',
          icon: 'windows',
          daemon: null,
          desktop: null,
          install_commands: [],
        },
        {
          platform: 'linux',
          display_name: 'Linux (Debian/Ubuntu)',
          icon: 'linux',
          daemon: null,
          desktop: null,
          install_commands: [],
        },
        {
          platform: 'macos',
          display_name: 'macOS',
          icon: 'apple',
          daemon: null,
          desktop: null,
          install_commands: [],
        },
      ].sort((a, b) => (a.platform === detectedOS ? -1 : b.platform === detectedOS ? 1 : 0));

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Download}
        title={t('DownloadsPage.header.title')}
        description={t('DownloadsPage.header.description')}
        onRefresh={() => refetch()}
        refreshing={isFetching}
      />

      {isError && (
        <InlineErrorBanner onRetry={() => refetch()}>
          {t('DownloadsPage.error.loadFailed')} {getApiErrorMessage(error)}
        </InlineErrorBanner>
      )}

      {/* Info banner */}
      <Alert>
        <Info className="h-4 w-4" />
        <AlertTitle>{t('DownloadsPage.infoBanner.title')}</AlertTitle>
        <AlertDescription>
          <strong>{t('DownloadsPage.buttons.daemonAgent')}</strong> · {t('DownloadsPage.infoBanner.daemonDesc')}
          <br />
          <strong>{t('DownloadsPage.buttons.desktopApp')}</strong> · {t('DownloadsPage.infoBanner.desktopDesc')}
        </AlertDescription>
      </Alert>

      {/* Feature highlights */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {[
          {
            icon: Wifi,
            iconClass: 'bg-info/10 text-info',
            title: t('DownloadsPage.features.protocols.title'),
            desc: t('DownloadsPage.features.protocols.desc'),
          },
          {
            icon: Shield,
            iconClass: 'bg-success/10 text-success',
            title: t('DownloadsPage.features.secure.title'),
            desc: t('DownloadsPage.features.secure.desc'),
          },
          {
            icon: Terminal,
            iconClass: 'bg-purple-500/10 text-purple-600 dark:text-purple-400',
            title: t('DownloadsPage.features.multiSite.title'),
            desc: t('DownloadsPage.features.multiSite.desc'),
          },
        ].map(({ icon: Icon, iconClass, title, desc }) => (
          <Card key={title}>
            <CardContent noOffset>
              <div className="flex items-center gap-3 mb-2">
                <div className={`flex h-9 w-9 items-center justify-center rounded-lg ${iconClass}`}>
                  <Icon className="w-4 h-4" />
                </div>
                <h2 className="font-semibold">{title}</h2>
              </div>
              <p className="text-sm text-muted-foreground">{desc}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* The site the install commands register the agent for */}
      <div className="space-y-2">
        <Label>{t('DownloadsPage.site.label')}</Label>
        <Select value={siteId} onValueChange={setPickedSiteId}>
          <SelectTrigger aria-label={t('DownloadsPage.site.label')} className="w-full sm:w-72">
            <SelectValue placeholder={t('DownloadsPage.site.placeholder')} />
          </SelectTrigger>
          <SelectContent>
            {sites.map((site: Site) => <SelectItem key={site.id} value={site.id}>{site.name}</SelectItem>)}
          </SelectContent>
        </Select>
        <p className="text-xs text-muted-foreground">
          {sitesError && !sitesData ? t('DownloadsPage.site.unavailable') : t('DownloadsPage.site.help')}
        </p>
        <AgentHttpsNote />
      </div>

      {/* Platform downloads */}
      {isLoading ? (
        <div className="grid grid-cols-1 gap-4">
          {[1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-48 w-full rounded-xl" />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {allPlatforms.map((info) => (
            <PlatformCard
              key={info.platform}
              info={info}
              siteId={siteId}
              isDetected={info.platform === detectedOS}
              releasesUnknown={isError && !data}
            />
          ))}
        </div>
      )}

      {/* Quick start flow */}
      <Card>
        <CardHeader>
          <CardTitle className="text-lg">{t('DownloadsPage.quickStart.title')}</CardTitle>
          <CardDescription>{t('DownloadsPage.quickStart.subtitle')}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
            {[
              {
                step: 1,
                title: t('DownloadsPage.quickStart.steps.download.title'),
                desc: t('DownloadsPage.quickStart.steps.download.desc'),
              },
              {
                step: 2,
                title: t('DownloadsPage.quickStart.steps.register.title'),
                desc: t('DownloadsPage.quickStart.steps.register.desc'),
              },
              {
                step: 3,
                title: t('DownloadsPage.quickStart.steps.approve.title'),
                desc: t('DownloadsPage.quickStart.steps.approve.desc'),
              },
              {
                step: 4,
                title: t('DownloadsPage.quickStart.steps.connect.title'),
                desc: t('DownloadsPage.quickStart.steps.connect.desc'),
              },
            ].map(({ step, title, desc }) => (
              <div key={step} className="flex gap-3">
                <div className="flex-shrink-0 w-8 h-8 rounded-full bg-primary/10 flex items-center justify-center text-sm font-bold text-primary">
                  {step}
                </div>
                <div>
                  <h3 className="font-semibold text-sm">{title}</h3>
                  <p className="text-xs text-muted-foreground mt-0.5">{desc}</p>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Version info */}
      {data && (
        <div className="text-xs text-muted-foreground text-center">
          {data.latest_version && <>{t('DownloadsPage.versionInfo.latest', { version: data.latest_version })} &middot; </>}
          {t('DownloadsPage.versionInfo.server', { version: data.server_version })}
        </div>
      )}
    </div>
  );
}

export default DownloadsPage;
