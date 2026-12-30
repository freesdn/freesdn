<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2024-2026 FreeSDN -->

# FreeSDN

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![CI](https://github.com/freesdn/freesdn/actions/workflows/ci.yml/badge.svg)](https://github.com/freesdn/freesdn/actions/workflows/ci.yml)

**A vendor-neutral, self-hosted infrastructure controller. One UI, one API, one credential vault -- for the hardware you already own.**

[Live demo](https://demo.freesdn.org) - [Full documentation](https://docs.freesdn.org) - [Quickstart](#quick-start)

---

## What is FreeSDN

FreeSDN is a unified management plane for mixed-vendor infrastructure: network switches and APs, firewalls, cameras, VoIP, hypervisors, storage, and more -- from a single web UI and REST API. It does not replace your vendors' native controllers; it sits in front of them, normalizes their APIs, and gives you a single place to observe and act across all of them at once.

The core idea is simple: most real-world environments run gear from three or four vendors. Omada switches, OPNsense firewalls, a Proxmox cluster, a Hikvision NVR, a FreePBX box. Today you log in to five different UIs. FreeSDN collapses that into one, with a shared org/site data model, RBAC, credential vault, audit log, and automation fabric underneath.

**Who it is for:** Homelabbers and small MSPs with mixed-vendor stacks who want one UI instead of eight. SMBs that have outgrown "log into each box" but cannot justify a five-figure commercial NMS. Infrastructure engineers who want to inspect how a vendor-agnostic abstraction layer is structured. If you are an enterprise buyer evaluating a commercial NMS, FreeSDN is probably not the right fit yet.

> **Support scope:** Linux **amd64** only; ARM64 appliance releases are not
> qualified. FreeSDN is maintained by its sole owner and developer: there is no
> commercial support contract, no SLA, and no third-party security audit or
> compliance certification. The HA overlay provides single-host service failover,
> not host-loss protection. Proxmox SDN apply stays blocked, and scheduled reports
> offer opt-in, authenticated SMTP notices (no attachments or external recipients).
> Read the [support boundary](docker/RELEASE-SUPPORT) before planning a deployment
> or an existing-site upgrade.

> **Early software, honestly.** FreeSDN is built and maintained by its sole owner and developer, who runs it in production on a mixed-vendor stack (Omada, Hikvision, Proxmox, OPNsense, and more). It's young software, but not a toy -- the maintainer runs it on real hardware. This release includes automated tests and internal review, but no third-party security audit or certification is claimed, and it has limited field exposure beyond the maintainer's deployment. The vendor matrix below says for each adapter what was tried on a real device, for reading and for changing apart; "Verified" means tried on the maintainer's own test devices, not field-hardened across every model and version. Evaluate it carefully for your environment before you depend on it, and please file bugs.

---

## Features at a glance

FreeSDN is organized into 10 modules. Each module is an independently loadable domain; you enable what you need.

| Module | What it does |
|---|---|
| **Network** | Switches, APs, VLANs, LAGs, PoE, RF health, rogue-AP detection, config backup with diff viewer, cross-controller VLAN alignment, firmware lifecycle |
| **Firewall** | Firewall rules, NAT, DHCP, DNS, VPN, IDS/IPS, routing, services, traffic shaper; VLAN distribution within a site, from its main gateway to its switch and WiFi controllers; drift detection |
| **Cameras** | IP cameras and NVRs -- live MJPEG/snapshot streaming, PTZ, recording playback, motion/LPR events, forensic export, legal hold |
| **VoIP** | PBX extensions, trunks, ring groups, queues, IVR, voicemail, CDR; SIP desk phone provisioning and fleet management |
| **Hypervisor** | VMs, containers, snapshots, storage, cluster HA, SDN zones, Ceph, per-VM and node-level firewall rules |
| **Backup** | Two tiers: `pg-backup` container for encrypted Postgres dumps with rclone off-site sync; in-app configuration snapshots (`.fsdn`, restored on the same installation) and a full export sealed with a passphrase (`.fsdnvault`) for moving to another machine |
| **Observability** | SNMP/syslog/NetFlow collector; real-time event stream; Prometheus metrics endpoint; importable Grafana dashboard and Prometheus alert rules |
| **AI Assistant** | Multi-provider LLM chat with tool calling against live infrastructure data -- experimental, useful for triage |
| **Access Control** *(coming soon)* | Data model, RBAC, and doors/readers schema ship, but the module is disabled by default and cannot be enabled yet -- physical door control has no adapter (its API refuses every request). |
| **Fabric** | App-interconnect layer: operations/events catalog, n8n workflow bridge, plugin hooks. Makes automation scriptable without touching core code. |

The architecture uses an organization -> site -> device hierarchy, application role and site-grant checks, credential encryption helpers, and staged adapter operations with explicit apply checks. These controls have operation-specific limits; they do not establish complete tenant isolation or universal device-write safety. Review [SECURITY.md](SECURITY.md) and the [release support boundary](docker/RELEASE-SUPPORT).

---

## Vendor support

What FreeSDN reads from a device and what it changes on it are graded apart. The grades come from the same record the application shows (`backend/app/adapters/maturity.py`), and a test keeps this table equal to it. They describe tests on real devices, not a certification or a support SLA, and not every firmware version. Try the operations you need on your own equipment first, and see the [release support boundary](docker/RELEASE-SUPPORT).

| Vendor | Reads | Changes | Manages |
|---|---|---|---|
| Omada (TP-Link) | **Verified** | **Partly proven** | Controller-managed switches, access points and gateways: VLANs, port profiles, WiFi networks, hotspot vouchers, 802.1X, RADIUS profiles, WireGuard, port forwarding, configuration backup with a diff viewer, events and alerts. Switch ports, PoE, WAN and switch ACLs have no real-device proof yet; a LAG or a port mirror is made on the controller. |
| OPNsense | **Verified** | **Partly proven** | Firewall, NAT, DHCP (Dnsmasq and Kea), DNS, VPN, routing, IDS/IPS, traffic shaper, system, diagnostics, interfaces, VLAN distribution, config.xml backup. The firmware update has no recording. |
| pfSense | **Verified** | **Proven** | Firewall, NAT, DHCP, DNS, WireGuard and OpenVPN, routing, services, VLAN distribution, through the pfSense REST API package v2 (pfSense CE). |
| MikroTik / RouterOS | **Verified** | **Partly proven** | Router, firewall, VLANs and bridges, queues, hotspot, VPN, BGP/OSPF, PPP/PPPoE, SNMP, CAPsMAN (the older wireless package), configuration backup. |
| Proxmox VE | **Verified** | **Partly proven** | VMs, containers, snapshots, backups, migration, high availability, firewall, cloud-init, certificates. Ceph, replication and SDN are shown, not changed. |
| Hikvision | **Verified** | **Partly proven** | IP cameras and recorders through ISAPI: live picture, recordings, PTZ, image and detection settings, events, clip export. PTZ other than zoom, recording schedules and two-way audio have no real-device proof yet. |
| FreePBX / Asterisk | **Verified** | **Proven** | Extensions, ring groups, inbound routes, queue members, calls, voicemail, call records. FreePBX offers no way to change trunks, queues or IVR menus from outside; FreeSDN shows them. |
| Grandstream | **Verified** | **Partly proven** | SIP desk phones: discovery, provisioning, line keys, reboot, status. FreeSDN does not push firmware yet. |
| UniFi (Ubiquiti) | **Verified** | **Partly proven** | Sites, devices, clients, networks, WiFi networks, firewall (legacy and zone-based), RADIUS, hotspot vouchers. What needs an adopted device (ports, PoE, radios, restart, adopt), client actions and changes to legacy firewall rules, firewall groups and traffic routes have no real-device proof yet. |
| TrueNAS (iXsystems) | **Verified** | **Proven** | Pools, datasets, snapshots, disks, temperatures, alerts, services, and a backup destination. FreeSDN deletes no pool or dataset and rolls back no snapshot. |
| OpenWrt | **Experimental** | **Partly proven** | Interfaces, firewall, port forwards, NAT, DHCP, DNS, static routes, WireGuard, VLAN distribution. Smart queues and backups have no real-device proof yet. |
| ONVIF generic | **Experimental** | **Partly proven** | Cameras of other makers: device, time, stream, image and motion settings, events. Tried on Hikvision cameras only. |
| Door controllers | **Not implemented** | **Not implemented** | The `access_control` data model ships; no door can be opened (the API refuses the request). |

Reads:
- **Verified** -- compared with real devices.
- **Experimental** -- works in our lab, with gaps in what was compared or in the devices tried.

Changes:
- **Proven** -- every change FreeSDN offers was made on a real device, read back and recorded.
- **Partly proven** -- the main ones were; the rest are covered by the automated tests only.

The full per-adapter detail (what exactly works, what does not, route prefixes, how to test) is in the [adapters reference](https://docs.freesdn.org/adapters/overview/) on docs.freesdn.org.

---

## Quick start

Full instructions with TLS, production hardening, and upgrade notes are at [docs.freesdn.org](https://docs.freesdn.org). The short version, on a Linux machine (x86-64) with Docker, Docker Compose v2, Python 3 and Git:

```bash
git clone https://github.com/freesdn/freesdn.git
cd freesdn
./install.sh --domain 192.168.1.50
```

Put the IP address of this machine there, as you will type it in the browser (a public DNS name works too, see below). Without `--domain` FreeSDN answers only as `https://localhost`, so only in a browser on the machine itself. At the end the installer prints the address and a one-time **setup code**, which the first page asks for.

The installer generates random secrets in an owner-only environment file (mode 0600), preserves existing credentials on reruns, builds all images, brings up the stack, and waits for the edge health check. Edge health alone does not prove recovery or production readiness. `./install.sh` defaults to the `lite` tier; pick a tier with `--tier lite|pro|max`. For a production (SMB) deployment with a public domain and automatic Let's Encrypt TLS:

```bash
./install.sh --tier pro --domain freesdn.example.com --email you@example.com
```

After boot, open the URL `install.sh` prints. For an IP address or `localhost` the certificate comes from Caddy's internal CA, so the browser warns until you trust it. Enter the setup code, and the first-run wizard walks through: admin account, organization, site, and initial controller configuration.

Access from another machine requires HTTPS with a certificate trusted by that client: production authentication uses Secure cookies. See [installation and recovery acceptance](docker/INSTALL-ACCEPTANCE) for the supported rehearsal and its limits.

FreeSDN **manages** your gear out of the box -- once you add a controller it can stage and apply configuration changes (behind login + RBAC; destructive actions need a confirmation), the same as the OPNsense, pfSense, Omada, or UniFi UIs once you're signed in. To kick the tires in **monitor-only** mode first, set `ADAPTER_READ_ONLY=true` in the file your installation reads (`.env.lite`, `.env.pro` or `.env.max`, by its tier) and run `./install.sh` again with the same options (FreeSDN reads and shows everything and refuses every configuration change; live operator controls such as camera PTZ and call control are refused too, while ping and traceroute keep working); flip it off when you're ready to let it manage.

See the [documentation](https://docs.freesdn.org) for the full setup walkthrough, day-two operations, and disaster recovery.

**Live demo:** [demo.freesdn.org](https://demo.freesdn.org) -- pre-seeded with synthetic data across all modules; read-only, no device credentials.

---

## System requirements

FreeSDN runs as a Docker Compose stack on a Linux host (Docker Engine + Compose v2). Rough sizing by tier:

| Tier | Use | Minimum | Recommended |
|---|---|---|---|
| `lite` | homelab / evaluation, single node | 2 vCPU, 4 GB RAM, 40 GB disk | 4 vCPU, 8 GB RAM, 60 GB SSD |
| `pro` | small production (TLS, public domain) | 4 vCPU, 8 GB RAM, 60 GB SSD | 4 vCPU, 16 GB RAM, 80 GB SSD |
| `max` | larger / HA (Valkey Sentinel) | 8 vCPU, 16 GB RAM, 100 GB SSD | 8+ vCPU, 32 GB RAM, NVMe |

Requirements scale with retention (metrics, events, camera footage) and device count; the defaults are tuned for roughly a 16 GB / 4-core host. The minimum of `lite` and `pro` holds for an update too: it builds the new images beside the running ones and took 15 GB more on `lite` and 21 GB more on `pro`. Most of that is Docker's build cache, which `docker builder prune` removes afterwards, also that of other software built on the machine. These figures are planning starting points, not measured production capacity or retention guarantees. Full sizing guidance is at [docs.freesdn.org](https://docs.freesdn.org).

---

## Backup, restore & upgrade

> **Existing database installations:** upgrading is an image-only update. The
> database stays on the Debian runtime, so your existing volume is adopted in
> place -- no logical migration, no new volume, no locale change.
> [The database runtime guide](docker/postgres/UPGRADING) covers the exceptional
> case where the entrypoint refuses a cluster it cannot safely serve.

> **Existing site OpenVPN profiles:** older site create/update paths could store
> profile content without encryption. Upgrade all writers and follow the
> [profile credential audit and maintenance guide](docker/VPN-PROFILE-MAINTENANCE).
> Rewriting current rows does not remove credentials from historical backups.

These essentials are kept in-repo so they are available offline and during an outage; the complete runbooks live at [docs.freesdn.org](https://docs.freesdn.org).

**Backup.** Coordinate encrypted backups of both application and log databases with the required application volumes, configuration and vault keys. The `pg-backup` service can retain encrypted dumps and optionally copy them off-site. The in-app `.fsdnvault` snapshot covers its supported contributors; it is not a complete installation backup or a substitute for database and file recovery. Verify restoration on isolated targets before relying on either mechanism.

**In-app archive storage and downloads.** Local-file and WebDAV downloads use bounded disk snapshots and shared transfer admission. Review [backup storage and transfer policy](docker/BACKUP-STORAGE-TRANSFERS) before changing filesystem ownership, volume mounts or transfer settings. These component checks do not establish full recovery, all-provider resource limits or enterprise production readiness.

**Restore.** Stop and fence all writers and external effects, preserve the original volumes, and recover both databases and required application files into separate isolated targets. Keep vault encryption keys unchanged, but prepare the [JWT recovery](docker/TOKEN-REVOCATION-UPGRADING), [queue reconciliation](docker/redis/QUEUE-BACKUP-RECOVERY) and [report delivery recovery](docker/SLA-REPORT-DELIVERY) procedures before starting general workers. Reconcile non-JWT credentials and potentially completed device operations. Validate schema, data and application behavior before cutover; starting the entire stack immediately after a database restore can replay jobs or accept restored credentials.

**Upgrade.** Do not run a blind image rebuild against an existing site's only data volumes. Preserve the old images, environment/vault keys, PostgreSQL and queue volumes, Sentinel state and complete backups first. The current database runtime and HA queue changes require the offline procedures in [PostgreSQL upgrading](docker/postgres/UPGRADING) and [HA queue upgrading](docker/redis/HA-UPGRADING); a migration guard must not be bypassed. Rehearse restoration on isolated copies and reconcile any potentially completed hardware jobs before cutover. Keep `SECRET_KEY` and `ENCRYPTION_SALT` unchanged. Restored authentication and report mail require the separate [JWT recovery](docker/TOKEN-REVOCATION-UPGRADING) and [report delivery recovery](docker/SLA-REPORT-DELIVERY) procedures. Coordinated customer migration remains an open release gate; same-image recreation tests do not close it.

**Migration safety.** Startup accepts a dedicated empty database or a single recognized migration revision. Fresh schema creation and revision stamping share one transaction, so interruption before commit does not leave a partial initialization. It refuses existing relations without migration history and empty, multiple or unknown revision metadata before changing schema. This deliberately removes the old automatic guess for unknown historical revisions. Preserve the original database and use its matching release and a reviewed migration plan; never stamp to head to bypass a refusal. See [database startup safety](docker/MIGRATION-STARTUP-SAFETY).

**Gateway certificate status.** Unavailable or unsupported inventory is an error, and unknown expiry dates require attention. The dashboard distinguishes these states from an empty inventory and hides stale health while refreshing. This is read-only expiry monitoring; it does not validate certificate trust or perform renewals. See [certificate inventory and expiry reads](docker/CERTIFICATE-INVENTORY-READS).

**Gateway trust and ACME summaries.** Each overview requires complete successful reads. Failed components cannot be reported as empty, and configuration-enabled badges do not claim successful certificate issuance or renewal. OPNsense CA/CRL and ACME parsing follows explicit version-specific contracts. See [trust-store and ACME inventory reads](docker/TRUST-ACME-INVENTORY-READS).

**Gateway firmware and WAN health.** Live firmware and monitor reads distinguish unavailable, unchecked and observed states. Firmware refresh contacts the adapter again instead of serving a five-minute cache entry. Health uses machine states, actual measurements and explicit active-default configuration; no-alarm monitor samples remain visible, including zero. Each panel validates the selected gateway and hides stale values while refreshing or after failure. See [system, firmware and health reads](docker/GATEWAY-SYSTEM-HEALTH-READS) for the read-only scope and remaining acceptance requirements.

**Gateway summary and complete inventories.** OPNsense device summaries use explicit system identity, interface inventory and active default-route data. Unknown readings stay unknown; measured zero remains zero. HAProxy and VPN reads reject incomplete inventories, validate public field types and mask VPN secrets. These read-only checks do not establish installed-firmware compatibility, monitored gateway health or managed backup durability; see `docker/GATEWAY-SUMMARY-INVENTORIES`.

**Gateway plugin read contracts.** Selected OPNsense Telegraf, CrowdSec, NetFlow, Squid, Monit and Tailscale reads use explicit upstream response contracts. Unknown service states and incomplete required data are unavailable rather than disabled. CrowdSec shows returned rows separately from total matches, with a 50-record limit. Metrics URLs omit user info, query and fragment data. These read-only fixtures do not establish compatibility with your installed plugin versions; see `docker/GATEWAY-PLUGIN-READ-CONTRACTS` and qualify the exact firmware before production use.

**Gateway live status reads.** Required component failures no longer become successful empty aggregate status. The selected status panels show loading, unavailable and retry states, suppress stale values during refresh, and validate the normalized response for the selected gateway. VPN raw-status rendering masks nested secret values. These checks do not establish complete firmware-schema coverage or live operational health; see [gateway aggregate reads](docker/GATEWAY-AGGREGATE-READS).

**Release build dependencies.** The shipped frontend Dockerfiles and CI use the qualified Node 24 LTS line (currently 24.22.2), with npm 12.2.2 and committed npm lockfiles. Node Current and prerelease versions are not release targets. Node is a build tool; the final frontend image serves static assets with Caddy (or the optional NGINX profile). Dependency updates belong in the release Dockerfiles, manifests and lockfiles, followed by fresh image builds, tests and vulnerability scans. Updating Docker or Node on the host does not patch already-built application images. LTS reduces migration risk; it does not mean an image is free of vulnerabilities.

---

## Technology stack

- **Backend:** Python 3.14, FastAPI, SQLAlchemy 2.0 (async), PostgreSQL 18 + TimescaleDB, Valkey (Redis-compatible), Celery 5
- **Frontend:** React 19, TypeScript 6, Vite 8, Tailwind 4, TanStack Query, Zustand, shadcn/ui, i18next (English, Spanish, Chinese)
- **Deploy:** Docker Compose with Caddy as the default TLS edge, an optional NGINX profile, and development/production overlays; Valkey Sentinel HA configuration is included but multihost failover is not yet qualified
- **Testing:** pytest + testcontainers (backend unit + integration); vitest + Playwright (frontend)

---

## Security

This release includes automated tests and internal review, but no third-party security audit or certification is claimed. The security model and threat model are documented at [docs.freesdn.org/security](https://docs.freesdn.org/security/model/). Report vulnerabilities privately -- see [SECURITY.md](SECURITY.md) for the process and the security@freesdn.org inbox.

Key posture points, honestly stated:

- Organization, site and role checks run in the application; PostgreSQL RLS is not an isolation boundary. Selected authorization and failure paths have automated coverage, with operation-specific limits documented in [SECURITY.md](SECURITY.md).
- Staged adapter operations require explicit apply checks. This does not establish that every device-write family is supported or safe; qualify the intended workflow on disposable targets. Proxmox SDN apply remains blocked.
- All plugins run **in-process with backend privileges**, including access to its network, filesystem and credentials. SDK permission declarations and loader import checks are not a process sandbox; install only trusted code.
- Valkey Sentinel provides broker-component failover support. This does not qualify appliance host-loss HA; the deployment still uses single-node PostgreSQL, and Patroni is not shipped.
- No compliance certifications (SOC 2, FedRAMP, etc.)

---

## How this project works

Every release is gated on acceptance that runs the
real stack: a fresh install driven as a user, an in-place upgrade from the
previously published release on a real volume, encrypted backup and restore into
a clean target, a failover drill, and a vulnerability scan of every shipped
image. The current version is whatever
[the latest release](https://github.com/freesdn/freesdn/releases/latest) says it
is; see the [changelog](CHANGELOG.md) for what changed. A version is not written
into this paragraph on purpose, because a hand-maintained one drifts: this file
spent a release cycle calling a published version "unreleased".

**License:** The core (this repo) is [AGPL-3.0-only](LICENSE). The agent and the SDK are MIT. If you run a modified version of FreeSDN to provide a network service to others, you must offer those users the corresponding source. This is deliberate -- it prevents anyone from taking FreeSDN, closing it, and reselling it as a hosted or embedded product without contributing back.

**Sole maintainer, no external pull requests.** FreeSDN is owned and developed by one maintainer, with AI tooling used for development and review. Independent peer review, a third-party security audit and enterprise support coverage are not claimed. External code PRs are not currently accepted. Bug reports and real-hardware field reports are very welcome via [GitHub Issues](https://github.com/freesdn/freesdn/issues). Code PRs will be closed without review.

**Want to extend it?** Build a plugin with the [MIT-licensed SDK](https://github.com/freesdn/freesdn-sdk) (published to PyPI as `freesdn-sdk`). Plugins can add operations, consume events, and wire into automation -- without touching core code and without needing a PR to land. Forks are allowed under AGPL but are not supported.

**Free and open source.** FreeSDN is free and open source under AGPL-3.0 -- no per-seat or per-device fees, no cloud lock-in.

---

## How to help

There are two ways to help move FreeSDN forward:

### Donate hardware

The depth of each adapter tracks the hardware the maintainer can test against. The Omada adapter is deep because the maintainer runs Omada in production. Switch ports and PoE on Omada and UniFi are not proven yet because the lab has no switch of either.

**The fastest path to getting your vendor supported or promoted is donating hardware.**

Terms (read these before shipping anything):

- Hardware transfers **permanently**. Ownership does not come back.
- During reverse-engineering the device may be modified, reflashed, **bricked, or destroyed**.
- It will **not** be returned under any circumstances.
- No compensation. No warranty. No guarantee of any outcome.
- In return: that vendor/model is permanently supported and tested in FreeSDN, and the donor is credited (opt-in) on the supporters wall.

Contact: [hardware@freesdn.org](mailto:hardware@freesdn.org) before shipping.

Current wishlist and shipping instructions: [DONATE.md](DONATE.md).

### Fuel ongoing development

As FreeSDN grows and we expand vendor coverage, you can help fuel ongoing development. The maintainer builds and reviews with AI tooling, so gifting a Claude or OpenAI Codex subscription to [fuel@freesdn.org](mailto:fuel@freesdn.org) directly funds that work. This is optional.

---

## Related repos

| Repo | License | What it is |
|---|---|---|
| [freesdn/freesdn](https://github.com/freesdn/freesdn) | AGPL-3.0-only | Core -- this repo |
| [freesdn/freesdn-agent](https://github.com/freesdn/freesdn-agent) | MIT | Lightweight edge agent with its own signed release pipeline |
| [freesdn/freesdn-sdk](https://github.com/freesdn/freesdn-sdk) | MIT | Plugin SDK, published to PyPI as `freesdn-sdk` |
| [freesdn/plugins](https://github.com/freesdn/plugins) | MIT | Official plugins (n8n bridge, plugin template, examples) |

The three websites (freesdn.org, docs.freesdn.org, demo.freesdn.org) are built and deployed separately to Cloudflare Pages and are not in these public repos.

---

## License

```
Copyright (C) 2024-2026 FreeSDN
SPDX-License-Identifier: AGPL-3.0-only
```

See [LICENSE](LICENSE) for the full text. The AGPL obligation in plain English: if you run a modified version of this software to provide a network service to others, you must make the source of your modified version available to those users. Running it for yourself or your organization -- with no modifications, or modifications you keep private -- does not trigger this obligation.

---

## Trademarks

All third-party product names, logos, and brands are the property of their respective owners. Product and company names used in FreeSDN (and in this documentation) are for identification purposes only, and their use does not imply endorsement or affiliation.

FreeSDN is an independent open-source project and is not affiliated with, endorsed by, or sponsored by any of the vendors whose products it integrates with, including TP-Link (Omada), Ubiquiti (UniFi and UniFi Protect), Cisco (Meraki), MikroTik, OPNsense, Netgate (pfSense), Proxmox, Sangoma (FreePBX), Grandstream, Hikvision, and iXsystems (TrueNAS).

See [TRADEMARKS.md](TRADEMARKS.md) for the full notice.
