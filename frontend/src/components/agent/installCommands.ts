// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * The commands that put an agent on a machine, as its command line and its releases take them
 * (agent/src/freesdn_agent/daemon/cli.py, .github/workflows/agent-release.yml). A release holds a .deb for Linux and a
 * single program for Windows and macOS: no MSI and no .pkg, although build scripts for both exist.
 *
 * An agent always registers itself: it has no option for an id or a key made here. `--site-id` is required.
 */
export type AgentPlatform = 'linux' | 'macos' | 'windows';

export const AGENT_PLATFORMS: ReadonlyArray<{ id: AgentPlatform; label: string }> = [
  { id: 'linux', label: 'Linux (Debian/Ubuntu)' },
  { id: 'windows', label: 'Windows' },
  { id: 'macos', label: 'macOS' },
];

export interface RegisterOptions {
  siteId: string;
  /** Without one the agent uses the machine's host name. */
  name?: string;
  agentType?: string;
  description?: string;
}

// On Linux the service runs as its own account with its own configuration folder; registered as root, it finds nothing.
const REGISTER: Record<AgentPlatform, string> = {
  linux: 'sudo -u freesdn-agent env XDG_CONFIG_HOME=/opt/freesdn-agent/config /opt/freesdn-agent/bin/freesdn-agent register',
  // Both as the user's own account: its login keychain holds the agent's key (agent/AGENT.md).
  macos: './macos-freesdn-agent register',
  windows: '.\\win64-freesdn-agent.exe register',
};

/** Typed text goes into a command somebody pastes into a shell, so nothing in it may be read as shell syntax. */
function quote(platform: AgentPlatform, value: string): string {
  if (platform !== 'windows') return `'${value.replace(/'/g, `'\\''`)}'`;
  // cmd and PowerShell share only the double quote; what either of them still expands inside it is left out.
  return `"${value.replace(/["$`%]/g, '').replace(/\\+$/, '')}"`;
}

export function registerCommand(platform: AgentPlatform, { siteId, name, agentType, description }: RegisterOptions): string {
  // The address this browser reached FreeSDN on: the agent registers with the same server.
  const parts = [REGISTER[platform], `--server ${window.location.origin}`, `--site-id ${siteId}`];
  if (name) parts.push(`--name ${quote(platform, name)}`);
  if (agentType && agentType !== 'site') parts.push(`--agent-type ${agentType}`);
  if (description) parts.push(`--description ${quote(platform, description)}`);
  return parts.join(' ');
}

/** All steps on one machine; a line that starts with # is a note. */
export function installCommands(platform: AgentPlatform, options: RegisterOptions, t: (key: string) => string): string[] {
  const register = registerCommand(platform, options);
  const approve = `# ${t('RegisterCommands.approveNote')}`;
  const foreground = `# ${t('RegisterCommands.foregroundNote')}`;
  switch (platform) {
    case 'linux':
      return ['sudo dpkg -i freesdn-agent_*.deb', register, approve, 'sudo systemctl enable --now freesdn-agent'];
    case 'macos':
      return [
        `# ${t('RegisterCommands.macNote')}`, 'chmod +x macos-freesdn-agent', register, approve,
        './macos-freesdn-agent daemon', `# ${t('RegisterCommands.macForegroundNote')}`,
      ];
    case 'windows':
      return [`# ${t('RegisterCommands.windowsNote')}`, register, approve, '.\\win64-freesdn-agent.exe daemon', foreground];
  }
}
