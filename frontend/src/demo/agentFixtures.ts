// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Agent releases for the demo. The latest version is the agent package's own
 * (`agent/pyproject.toml`, pinned by agentParity.test.ts): the demo must never
 * offer an agent version that does not exist. File names are those of a release
 * (.github/workflows/agent-release.yml). The downloads page payload is
 * built the way `agent_downloads.py` builds it, including its install commands.
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import { demoCameraId } from './identity';

const iso = (minutesAgo = 0) => new Date(Date.now() - minutesAgo * 60_000).toISOString();
/** 64 hex chars, stable per key (made up; not a real artifact's digest). */
const sha256 = (key: string) => (demoCameraId(key) + demoCameraId(`${key}#2`)).replace(/-/g, '');

export const AGENT_LATEST = '1.0.7';
const PREVIOUS = '1.0.6';
const OLDER = '1.0.4';

type Release = {
  id: string; version: string; platform: string; agent_type: string; download_url: string;
  checksum_sha256: string; file_size: number; release_notes: string; min_backend_version: string;
  is_latest: boolean; is_prerelease: boolean; published_at: string; download_count: number;
};

const ARTIFACT: Record<string, Record<string, string>> = {
  windows: { daemon: 'win64-freesdn-agent.exe', desktop: 'win64-freesdn-agent-gui.exe' },
  linux: { daemon: 'freesdn-agent_{v}_amd64.deb' },
  macos: { daemon: 'macos-freesdn-agent' },
};

const release = (version: string, platform: string, agentType: string, minutesAgo: number, size: number, downloads: number): Release => {
  const file = `${version}/${ARTIFACT[platform][agentType].replace('{v}', version)}`;
  const id = demoCameraId(`agent-release-${platform}-${agentType}-${version}`);
  return {
    id,
    version,
    platform,
    agent_type: agentType,
    // Same form as an uploaded release (agent_release_deletion.py): served by the instance itself.
    download_url: `/api/v1/agents/releases/${id}/binary`,
    checksum_sha256: sha256(file),
    file_size: size,
    release_notes: version === AGENT_LATEST
      ? 'A full scan of a /24 network ends in about four minutes, one device can no longer spoil a scan, and the key keeps to the encrypted way.'
      : version === PREVIOUS
        ? 'Stays online behind a busy syslog, starts a listener that failed again, and tries a new version before it replaces the old one.'
        : 'Older release. Its update to a later version may need one restart of the agent by hand.',
    min_backend_version: '26.11.0',
    is_latest: version === AGENT_LATEST,
    is_prerelease: false,
    published_at: iso(minutesAgo),
    download_count: downloads,
  };
};

// agent/CHANGELOG.md: 1.0.7 has the date 2026-12-27, 1.0.6 has 2026-12-24, 1.0.4 shipped on 2026-11-11. 1.0.5 is not published on its own.
const DAY = 1440;
const ageDays = (iso8601: string) => Math.max(1, Math.round((Date.now() - Date.parse(iso8601)) / 86_400_000));
export const agentReleases: Release[] = [
  release(AGENT_LATEST, 'windows', 'daemon', ageDays('2026-12-27') * DAY, 41_300_000, 14),
  release(AGENT_LATEST, 'windows', 'desktop', ageDays('2026-12-27') * DAY, 88_800_000, 6),
  release(AGENT_LATEST, 'linux', 'daemon', ageDays('2026-12-27') * DAY, 37_000_000, 27),
  release(AGENT_LATEST, 'macos', 'daemon', ageDays('2026-12-27') * DAY, 39_500_000, 2),
  release(PREVIOUS, 'windows', 'daemon', ageDays('2026-12-24') * DAY, 41_200_000, 61),
  release(PREVIOUS, 'windows', 'desktop', ageDays('2026-12-24') * DAY, 88_700_000, 23),
  release(PREVIOUS, 'linux', 'daemon', ageDays('2026-12-24') * DAY, 36_900_000, 118),
  release(PREVIOUS, 'macos', 'daemon', ageDays('2026-12-24') * DAY, 39_400_000, 9),
  release(OLDER, 'windows', 'daemon', ageDays('2026-11-11') * DAY, 39_800_000, 204),
  release(OLDER, 'linux', 'daemon', ageDays('2026-11-11') * DAY, 35_100_000, 311),
];

// Verbatim from PLATFORM_META in backend/app/api/v1/endpoints/agent_downloads.py.
const PLATFORM_META: Record<string, { display_name: string; icon: string; install_commands: string[] }> = {
  windows: {
    display_name: 'Windows',
    icon: 'windows',
    install_commands: [
      '# Download win64-freesdn-agent.exe, then in its folder:',
      '# (<SITE-UUID>: open the site in FreeSDN and take it from the address bar)',
      '.\\win64-freesdn-agent.exe register --server https://freesdn.example.com --site-id <SITE-UUID> --name "Office Agent"',
      '# Approve the agent in FreeSDN UI → Agents',
      '.\\win64-freesdn-agent.exe daemon',
    ],
  },
  linux: {
    display_name: 'Linux (Debian/Ubuntu)',
    icon: 'linux',
    install_commands: [
      'sudo dpkg -i freesdn-agent_*.deb',
      "# Register as the service's account; what root registers it cannot read",
      '# (<SITE-UUID>: open the site in FreeSDN and take it from the address bar)',
      'sudo -u freesdn-agent env XDG_CONFIG_HOME=/opt/freesdn-agent/config /opt/freesdn-agent/bin/freesdn-agent register --server https://freesdn.example.com --site-id <SITE-UUID> --name "DC Agent"',
      '# Approve in FreeSDN UI → Agents',
      'sudo systemctl enable --now freesdn-agent',
    ],
  },
  macos: {
    display_name: 'macOS',
    icon: 'apple',
    install_commands: [
      'chmod +x macos-freesdn-agent',
      '# (<SITE-UUID>: open the site in FreeSDN and take it from the address bar)',
      './macos-freesdn-agent register --server https://freesdn.example.com --site-id <SITE-UUID> --name "Mac Agent"',
      '# Approve in FreeSDN UI → Agents',
      './macos-freesdn-agent daemon',
    ],
  },
};

const latest = (r: Release): S['AgentReleaseLatest'] => ({
  version: r.version, platform: r.platform, agent_type: r.agent_type, download_url: r.download_url,
  checksum_sha256: r.checksum_sha256, file_size: r.file_size, release_notes: r.release_notes,
});

export const downloadsPage = (serverVersion: string): S['DownloadsPageResponse'] => {
  const current = agentReleases.filter((r) => r.is_latest);
  const pick = (platform: string, agentType: string) => {
    const r = current.find((x) => x.platform === platform && x.agent_type === agentType);
    return r ? latest(r) : null;
  };
  const platforms = [...new Set(current.map((r) => r.platform))].map((platform) => ({
    platform,
    ...PLATFORM_META[platform],
    daemon: pick(platform, 'daemon'),
    desktop: pick(platform, 'desktop'),
  }));
  return { platforms, latest_version: AGENT_LATEST, server_version: serverVersion };
};
