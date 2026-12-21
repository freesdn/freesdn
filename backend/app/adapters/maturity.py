# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Adapter maturity — the project's honest live-validation record.
================================================================

THE single source of truth for "have we actually proven this adapter against
real hardware?" It drives the UI maturity badges (Verified / Experimental) and
the docs, so a user never sees an integration presented as supported when it has
only ever been *assumed* to work.

Honesty rules (mirrors the feature-readiness rubric):

* An adapter is **VERIFIED only with real-hardware evidence.** Never on protocol
  similarity alone ("pfSense is like OPNsense", "Dahua is like Hikvision") — that
  assumption is exactly the oversell this record exists to prevent.
* **VERIFIED can only be granted here**, by the project's validation record — an
  adapter (or a third-party plugin) can never self-declare verified.
* Anything **not listed defaults to EXPERIMENTAL** — the safe, non-overselling
  default.

Owner-reviewed: edit this one table when an adapter is genuinely live-validated.
"""

from dataclasses import dataclass

from app.adapters.base import AdapterMaturity, WriteMaturity


@dataclass(frozen=True)
class MaturityInfo:
    """An adapter's honest maturity + a short human note explaining it.

    ``maturity`` grades the READ surface (live monitoring/discovery), which is
    what the owner's real 2-site fleet + lab exercise daily. ``write_maturity``
    grades the WRITE surface SEPARATELY — a release-honesty audit found that most
    adapters' writes are code-complete + unit-tested but NOT yet proven on real
    hardware, so a single "Verified" badge oversold them. The two grades drive a
    split UI badge ("Reads: Verified · Writes: …") and honest public docs.
    """

    maturity: AdapterMaturity
    notes: str = ""
    write_maturity: WriteMaturity = WriteMaturity.MOCK_TESTED
    write_note: str = ""


_VERIFIED = AdapterMaturity.VERIFIED
_EXPERIMENTAL = AdapterMaturity.EXPERIMENTAL
_W_LIVE = WriteMaturity.LIVE_VALIDATED
_W_PARTIAL = WriteMaturity.PARTIAL
_W_MOCK = WriteMaturity.MOCK_TESTED

#: Adapters kept in the code but offered nowhere: not among discovery's drivers (listed,
#: detailed or matched), the setup wizard's controller types or the maturity list. The
#: registry still loads them. UniFi Protect is off the list for 27.01 until there is
#: real gear to record it on (owner decision, 2026-12-15).
HIDDEN_ADAPTERS: frozenset[str] = frozenset({"unifi_protect"})
_W_DISABLED = WriteMaturity.DISABLED
_W_EXPERIMENTAL = WriteMaturity.EXPERIMENTAL

# adapter id -> honest maturity. Absent ⇒ EXPERIMENTAL (see ``get_maturity``).
# Keep this list HONEST: move an adapter up to VERIFIED only after it has been
# proven against real hardware, never on assumption.
ADAPTER_MATURITY: dict[str, MaturityInfo] = {
    # ── 🟢 READS VERIFIED — proven live on real hardware (maintainer's 2-site
    # fleet / lab). WRITES are graded SEPARATELY below: most are code-complete +
    # gated + unit-tested but NOT yet proven on hardware (a release-honesty audit
    # found the single "Verified" badge oversold them). Reads stay Verified — they
    # run live daily; mock-CI is a regression caveat, not a read-validation claim.
    "omada": MaturityInfo(
        _VERIFIED,
        # PARTIAL since 2026-12-15: recorded on the lab Omada Software Controller 6.3
        # (6.3.0.111, the version of the maintainer's OC300),
        # tests/adapters/test_omada_write_cassette.py: a VLAN network created, changed
        # twice and deleted, and a port profile created, changed and deleted, each read
        # back on the controller (cassettes omada/write_vlan_lifecycle and
        # omada/write_port_profile_lifecycle). 802.1X on 6.3 (omada/write_dot1x_settings):
        # a field the controller does not have is refused before anything is sent; one it
        # takes only while 802.1X is on is reported unapplied on the read-back. Before: MOCK_TESTED
        # (no real-device write recorded). Since 2026-12-15 the same file also records SSIDs,
        # SNMP and remote logging, site time, the mail server, general settings, hotspot
        # vouchers, reboot schedules, the site LED, IP / MAC / domain groups, rate limits,
        # time ranges, OUI profiles and port forwarding (20 omada/write_* cassettes, with
        # static routes, gateway ACLs, policy routes and DHCP reservations, which no FreeSDN
        # page writes yet); since 2026-12-16 RADIUS profiles with accounting
        # (omada/write_radius_profiles) and WireGuard interfaces and peers
        # (omada/write_wireguard), and the ALG and attack defense (omada/write_firewall_settings,
        # which also records UPnP off and an IDS/IPS change 6.3 does not keep without a
        # gateway), URL filter rules (omada/write_url_filters) and the site mesh setting
        # (omada/write_site_mesh). Still PARTIAL: 1:1 NAT (the lab has no static-IP WAN),
        # switch ACLs, PoE, the other VPNs, UPnP and IDS/IPS turned on (they need a
        # gateway), firmware upgrade schedules (6.3 needs an adopted device, -34547), WAN
        # and the rest have no recording.
        write_maturity=_W_PARTIAL,
        write_note="Proven on a real Omada Software Controller 6.3 (recorded), each change "
        "read back on the controller: VLAN networks, switch port profiles, SSIDs and hotspot "
        "vouchers, 802.1X, SNMP and remote logging, site time, the site LED and reboot "
        "schedules, the mail server and general settings, IP, MAC and domain groups, rate "
        "limits, time ranges, OUI profiles, RADIUS profiles, WireGuard interfaces and peers, "
        "the ALG and attack defense, URL filter rules, the site mesh setting and port "
        "forwarding. A value the controller would drop or change without saying so is "
        "refused before anything is sent. The other writes (1:1 NAT, switch ACLs, PoE, the "
        "other VPNs, UPnP and IDS/IPS, WAN and the rest) are gated and unit-tested, with no "
        "real-device proof yet.",
    ),
    "hikvision": MaturityInfo(
        _VERIFIED,
        # PARTIAL since 2026-12-09: recorded on both lab cameras (DS-2CD2183G0-I V5.6.821
        # and DS-2CD2787G3T V5.8.40), tests/adapters/test_hikvision_write_cassette.py:
        # brightness, motion sensitivity, privacy masks, line crossing and intrusion each
        # changed and put back, a reboot; the NTP interval on both cameras (each one's NTP
        # server write ran through FreeSDN's staged route); continuous zoom on the
        # newer camera's motorized lens, its position read back on the camera. Not
        # recorded: pan and tilt, presets and patrols (neither camera pans), recording
        # schedule and holidays (no SD card yet), face detection, thermal, auto-tracking,
        # two-way audio. Contrast, saturation and sharpness ran live through FreeSDN on
        # both cameras, not recorded. Before: MOCK_TESTED.
        write_maturity=_W_PARTIAL,
        write_note="Proven on two real Hikvision cameras (recorded, two firmware "
        "generations): brightness, motion detection sensitivity, privacy masks, line "
        "crossing and intrusion detection each changed, read back on the camera and put "
        "back, a reboot, the NTP server and interval, and zoom on a motorized lens. Not "
        "proven on hardware yet: pan and tilt, presets and patrols, recording and holiday "
        "schedules, face detection, thermal, auto-tracking and two-way audio.",
    ),
    "grandstream": MaturityInfo(
        _VERIFIED,
        # PARTIAL since 2026-12-09: recorded on the lab GXP2170 (firmware 1.0.11.106),
        # tests/adapters/test_grandstream_write_cassette.py: a BLF key through the key
        # table and the saved table put back, the screen label through set_phone_config
        # and back, the brightness through provision_phone and back, a SIP account push
        # (account 2, registered on the lab FreePBX: pushed, read back, pushed back, the
        # line registered after), a reboot. Not recorded: firmware_upgrade, and
        # factory_reset (owner: no factory reset of the lab phone). Before: MOCK_TESTED.
        write_maturity=_W_PARTIAL,
        write_note="Proven on a real Grandstream GXP2170 (recorded): a BLF key set through "
        "the phone's key table and the saved table put back, the account's screen label "
        "changed and put back, the screen brightness pushed through provisioning and put "
        "back, and a SIP account pushed with a real PBX's credentials and put back, the "
        "line registered after; each read back on the phone, and a reboot. Firmware "
        "upgrade and factory reset are not proven on hardware.",
    ),
    "opnsense": MaturityInfo(
        _VERIFIED,
        # PARTIAL since 2026-12-05: write lifecycles recorded on the lab 26.7 (95 of
        # the client's 98 POST methods by 2026-12-08, reboot and halt as the call and
        # the box's answer; the two left are the firmware check and update; the third,
        # ISC on an interface, was removed 2026-12-10: OPNsense has no such API), and
        # three real lockouts put back by
        # FreeSDN's own guard (two rule loads, one port forward; no cassette can hold a
        # refused connection). Not
        # LIVE_VALIDATED while any write has no recording.
        write_maturity=_W_PARTIAL,
        write_note="Proven on a real OPNsense 26.7 (recorded lifecycles): a VLAN created, "
        "renamed and deleted on the LAN parent, a DNS host override created, edited and "
        "deleted, a static route created disabled, enabled and deleted, a firewall alias "
        "created, edited and deleted, a firewall rule created disabled, enabled, edited "
        "and deleted, a port forward created, "
        "edited, switched off and deleted, and a source NAT rule created, edited, switched "
        "off and deleted, each loaded into the running rules, a traffic shaper pipe, "
        "queue and rule created, changed and deleted, a WireGuard instance and peer "
        "created, changed and deleted, one side of a site-to-site WireGuard tunnel "
        "pushed from FreeSDN's generated keys and removed again, a DHCP static map (a "
        "Dnsmasq host) created, "
        "moved and deleted, a DNS domain override (a Query Forwarding entry) "
        "created, moved, switched off and deleted, an OpenVPN server instance "
        "(with a certificate from the trust store) created, switched on and deleted, "
        "an OpenVPN client instance from the gateway page's fields connected to it, "
        "its session ended from the page and the client deleted, "
        "a DHCP scope (a Dnsmasq range) created and deleted for a distributed VLAN on "
        "the interface the operator routed it on, IDS turned on, a rule turned off and "
        "on, the alert log cleared, the service stopped, started and restarted and IDS "
        "turned off again, ET Open rules downloaded and one of them switched on and off "
        "with IDS turned off, a configuration history entry restored and another "
        "deleted, a cron job created, changed and deleted and the cron service stopped, "
        "started and restarted, a Kea DHCP subnet created and deleted, an IPsec tunnel to "
        "a pfSense peer disconnected and connected again, ping and traceroute run, the "
        "ARP table flushed, and a reboot and a halt (recorded as the call and the "
        "firewall's answer; the lab firewall went away and came back with every service "
        "running). "
        "OPNsense 26.7 removed the "
        "rollback timer, so FreeSDN guards each rule and NAT load itself: if the change "
        "cuts it off, it puts the configuration from before the change back (tested on the "
        "lab firewall). No recording: the firmware check and update (not run). The older "
        "ISC DHCP server has no API for its settings or static maps, so FreeSDN manages "
        "DHCP through Dnsmasq and Kea.",
    ),
    "truenas": MaturityInfo(
        _VERIFIED,
        notes="Every read is recorded on a real TrueNAS (Community Edition 25.10.8, "
        "lab): pools, datasets, snapshots, disks, temperatures, alerts, services and "
        "data protection.",
        write_maturity=_W_LIVE,
        # LIVE_VALIDATED 2026-12-07, the first adapter with every offered write
        # recorded: tests/adapters/test_truenas_ws_write_cassette.py replays the
        # lab TrueNAS 25.10.8 (WebSocket and HTTPS file channels) for pool create
        # (mirror, RAIDZ1), dataset create, snapshot create and delete, scrub, the
        # Fabric blob upload and the backup destination (save, read back, replace,
        # prune). Recording found and fixed two bugs: a scrub that never ran
        # (pool.scrub.run) and file channels without the key when it is stored in
        # the password field. Before: PARTIAL since 2026-10-09 on the 26.08.4
        # hand check of the backup destination on TrueNAS 26.0 (no cassette).
        write_note="Every write FreeSDN offers on TrueNAS is recorded on a real "
        "TrueNAS (Community Edition 25.10.8, lab): pool create (mirror and RAIDZ1), "
        "dataset create, snapshot create and delete, scrub, the staged blob upload, "
        "and the backup destination (save, read back, replace and prune). Not "
        "offered: deleting a pool or a dataset and rolling back a snapshot (they "
        "destroy data).",
    ),
    "mikrotik": MaturityInfo(
        _VERIFIED,
        write_maturity=_W_PARTIAL,
        write_note="WireGuard writes are recorded on a real RouterOS (the lab CHR 7.25.2): a "
        "site-to-site tunnel FreeSDN generated, pushed, replaced and removed (it "
        "comes up and shakes hands with an OPNsense; routing the other side's networks over "
        "it is still set up on the router), and the VPN page's staged interface and peer "
        "create, edit and delete. So are the VPN tab's L2TP server settings (IPsec required, "
        "then optional, with a pre-shared key) and PPTP server settings, changed and put "
        "back, and, through the API (no page offers them), an IPsec profile, proposal, peer, "
        "identity and tunnel policy created, changed and deleted (a policy that would drop or hold "
        "FreeSDN's own traffic to the router is refused); a tunnel set up that way comes up "
        "with an OPNsense, and the gateway page's IPsec view reads it. An SNMPv3 user is "
        "recorded too: "
        "created with "
        "authentication, given privacy and deleted through the staged path (a v1/v2c "
        "community is refused), and a live OpenVPN session (FreeSDN's own client) "
        "listed and ended from the gateway page. Firewall writes are recorded through the "
        "staged path: filter rules created, edited, switched on and off, reordered and "
        "deleted (an edit from a page loaded before an upgrade, an edit that empties a "
        "match, an order that leaves a rule out and a rule not on the router are refused), "
        "a NAT and a mangle rule created, edited and deleted, and an address-list entry "
        "added and removed. So are the IP, DNS and DHCP writes: an address and a pool, A, "
        "CNAME and TXT records, the resolver settings, a DHCP server, a static lease and a "
        "DHCP network, each created, edited where offered and removed. So are a VLAN "
        "(created, changed, switched off and on, deleted; the port FreeSDN reaches the "
        "router through is never switched off or removed), a bridge (created, changed and "
        "deleted from the Interfaces tab's form) and a bridge VLAN entry, and a simple queue, a "
        "queue tree and a PCQ queue type. So are PPP and routing: a PPP profile, a PPPoE "
        "account, a PPPoE server and client, static routes, an OSPF instance, area, area "
        "range and interface template, and a BGP template, instance and connection, each "
        "created, changed where offered and deleted. So are the system settings: a service "
        "switched off and on (switching off or moving the service FreeSDN reaches the "
        "router through is refused), the NTP client's servers set from the System tab and "
        "put back, and the router's name changed and changed back, binary backups (with and "
        "without a password), an export to a file and an uploaded file listed and deleted, "
        "the neighbour discovery settings changed and put back, a binary backup restored (the "
        "router reboots into it and comes back), and a reboot and a shutdown carried out. So "
        "are the hotspot "
        "settings: a user profile and a login profile created, changed and deleted, a server "
        "created on a LAN port, renamed, switched on and off and deleted (switching one on, or "
        "moving a running one, onto the interface FreeSDN reaches the router through is "
        "refused), a walled-garden entry added and removed, and a hotspot user created, "
        "changed and deleted. So are the security "
        "settings: the SNMP tab's contact and location set and put back, a trap target added "
        "and removed, a RADIUS client created, changed and deleted, certificates (a CA "
        "created, changed and signed, a certificate signed by it and revoked, both deleted) "
        "and a read-only router login created, changed and deleted (a second one under the "
        "same name in other letter case is refused). So are the VLAN distribution's steps: "
        "a brain's VLAN interface with its gateway address, its DHCP scope and its subnet "
        "address list, created and retracted (an address someone added to that interface "
        "goes with it), and a limb's bridge VLAN entry and its own DHCP server switched off. "
        "CAPsMAN uses the older "
        "CAPsMAN menu (the wireless package): a router whose CAPsMAN comes with the newer "
        "wifi package shows none there. The other RouterOS writes are "
        "implemented and unit-tested, with no real-device proof yet.",
    ),
    "freepbx": MaturityInfo(
        _VERIFIED,
        "Monitoring and reads are live-validated on a real PBX.",
        # LIVE_VALIDATED 2026-12-08, every offered write recorded on the lab FreePBX
        # 17.0.33: tests/adapters/test_freepbx_write_cassette.py (extension, ring group
        # and inbound route lifecycles, Apply Config) and, over AMI,
        # tests/adapters/test_freepbx_ami_cassette.py (queue members; a call originated;
        # a call hung up and transferred, held by the PBX on a Local channel to a hold
        # number, as no phone was registered: the same Hangup and Redirect actions a
        # call between phones gets; and ami_phone_to_phone, a real call between the lab
        # GXP2170's two lines, hung up and transferred). Trunk, queue and IVR changes are
        # refused (FreePBX's API has no mutation for them). Before: PARTIAL since 2026-12-08.
        write_maturity=_W_LIVE,
        write_note="Every write FreeSDN offers on FreePBX is recorded on a real FreePBX "
        "17.0.33 (lab): an extension, a ring group and an inbound route each created, "
        "changed and deleted through FreePBX's API and read back on the PBX, and Apply "
        "Config; over Asterisk's manager interface (AMI), a queue member added and removed, "
        "each read back, calls started, and calls transferred and hung up, on a call the "
        "PBX held itself and on a real call between two phone lines. FreePBX's API cannot "
        "change trunks, queues or IVR menus (FreeSDN refuses them and says where to change "
        "them).",
    ),
    "proxmox": MaturityInfo(
        _VERIFIED,
        "Read-only monitoring is live-validated on a real cluster.",
        # PARTIAL since 2026-12-08: the VM lifecycles are recorded on the lab cluster
        # (Proxmox VE 9.3.1, tests/adapters/test_proxmox_write_cassette.py) and run end
        # to end through FreeSDN's staged and reviewed paths there
        # (docs/agents/tools/proxmox_e2e.py); HA resources and VE 9 HA rules, the
        # firewall and backup jobs since 2026-12-08 (ha_lifecycle, firewall_lifecycle,
        # backup_job_lifecycle), storage upload and deletion and a task stop since
        # 2026-12-08 (storage_upload_lifecycle, task_stop_lifecycle), the backup prune,
        # a custom certificate and node reboot and shutdown since 2026-12-08
        # (backup_prune_lifecycle, certificate_lifecycle, node_reboot, node_shutdown). Not
        # LIVE_VALIDATED while ACME renewal (no ACME account in the lab), the package
        # list refresh (a download) and HA groups (Proxmox VE 8) have no recording.
        # Before: MOCK_TESTED (DISABLED until 2026-11-12, which was false).
        write_maturity=_W_PARTIAL,
        write_note="Proven on a real Proxmox VE 9.3.1 cluster (lab, recorded): a VM "
        "created, its configuration changed, a snapshot taken, rolled back and deleted; "
        "started, stopped, and migrated offline to another node and back; fully cloned to "
        "another node; backed up, restored into a new VMID; the backup and each VM "
        "deleted; a container created from a template, changed, snapshotted and rolled "
        "back, started, stopped, migrated to another node and back, fully cloned and "
        "deleted; a VM put under HA, a node-affinity HA rule created, changed and "
        "deleted, and the VM taken out of HA; a VM's firewall options and rules set, "
        "changed, moved and deleted, and a disabled rule at cluster and node level; a "
        "disabled backup job created, changed and deleted; an ISO uploaded with its "
        "checksum (Proxmox checks it: a wrong one keeps nothing) and deleted; a running "
        "task stopped; old backups pruned by keep options exactly as Proxmox's dry run "
        "showed; a custom certificate uploaded, replaced and deleted; a node rebooted "
        "and another shut down, the cluster quorate throughout; a VM's cloud-init settings "
        "set and an emptied one removed; every step read back on "
        "the cluster. Not recorded yet: ACME certificate renewal, the package list "
        "refresh and HA groups (Proxmox VE 8). Ceph, replication and SDN writes are "
        "intentionally unavailable.",
    ),
    "unifi": MaturityInfo(
        _VERIFIED,
        "Reads + device discovery live-validated on a real UCG Fiber (UniFi OS "
        "5.1.19 / Network 10.4.57) over Tailscale: both the v1 classic and v2 "
        "modern (zone-based-firewall) API lanes.",
        write_maturity=_W_PARTIAL,
        # PARTIAL: the writes a console without devices takes are recorded on the lab
        # console (tests/adapters/test_unifi_write_cassette.py replays them); every
        # write that needs an adopted device, client actions and traffic routes are not.
        write_note="Recorded on a lab UniFi OS Server console (Network 11.1.61, "
        "December 2026): a network (VLAN) created, renamed and deleted; a WLAN "
        "created, enabled, given a new passphrase and deleted; each settings tab's "
        "create as FreeSDN stages it (static route, firewall zone, port profile, "
        "static DNS record, RADIUS user, hotspot operator and voucher), then deleted; "
        "and one-field updates of a static DNS record, a firewall zone, a firewall "
        "policy and a NAT rule, sent as the whole object Network 11 needs. Not "
        "recorded: writes that need an adopted device (ports, PoE, radios, restart, "
        "adopt, locate), client actions, firewall groups, legacy firewall rules, "
        "traffic routes and rules (the lab console has no gateway) and WLAN groups "
        "(Network 11 refuses a WLAN group create). In June 2026 a UCG Fiber "
        "(Network 10.4.57) took a VLAN create and delete, and a wider set was tried "
        "live without recordings.",
    ),
    # ── 🟡 EXPERIMENTAL — real adapter, NOT yet verified on real hardware ──
    # Listed explicitly to carry an honest note; EXPERIMENTAL is also the default
    # for anything absent, so new/plugin adapters are never oversold.
    "unifi_protect": MaturityInfo(
        _EXPERIMENTAL,
        "Adapter implemented; not yet verified on real hardware.",
        write_maturity=_W_EXPERIMENTAL,
    ),
    # VERIFIED reads since 2026-12-06: the last open read, WireGuard (the package
    # installed on the lab box), recorded with a real tunnel and peer.
    "pfsense": MaturityInfo(
        _VERIFIED,
        "Speaks the pfSense REST API package v2 (pfrest, which supports pfSense CE "
        "2.8.1 and 2.9.x). Every read is recorded on a real pfSense CE 2.8.1 with "
        "pfrest v2.11.1 in the project lab, VPN, certificate and "
        "outbound NAT reads with real objects too (an OpenVPN server, IPsec phases, a "
        "WireGuard tunnel and peer), a live IPsec tunnel to the lab OPNsense and a lab "
        "client's DHCP lease. VPN writes are the gateway page's OpenVPN and WireGuard "
        "ones and a site-to-site WireGuard tunnel FreeSDN generated (see writes).",
        # PARTIAL since 2026-12-04: write lifecycles recorded on that box (thirteen
        # since 2026-12-05). LIVE_VALIDATED on 2026-12-08, once the reboot and the halt
        # were recorded too: tests/adapters/test_pfsense_write_cassette.py replays every
        # write FreeSDN offers on pfSense.
        write_maturity=_W_LIVE,
        write_note="Every write FreeSDN offers on pfSense is recorded on a real pfSense CE "
        "2.8.1 with pfrest v2.11.1 (lab): firewall rule create, edit, enable and delete; a "
        "VLAN with its "
        "interface assignment, renamed from the VLAN page (the VLAN's and the "
        "interface's description) and deleted; create, edit and delete of a firewall "
        "alias, a port "
        "forward (with its linked rule), a DNS host override, a DNS domain override, "
        "a DHCP static mapping and a static route; one side of a site-to-site WireGuard "
        "tunnel pushed from FreeSDN's generated keys and removed again (it comes up; "
        "routing the other side's networks over it is still set up on the box); "
        "a WireGuard tunnel and a peer on it created, edited and deleted from the "
        "gateway page (a tunnel with peers is not deleted: pfSense would hand them to "
        "the next tunnel under its name); an OpenVPN server and client created with a "
        "certificate signed by a CA on the box, edited and deleted from the gateway "
        "page (the server comes up with its own TLS key); a connected OpenVPN client "
        "ended from the gateway page (pfSense tells it to stop); "
        "service stop, start and restart (a "
        "service the box does not have is refused); and the network distribution "
        "steps for a VLAN with DHCP (VLAN interface with its address, DHCP scope, "
        "subnet alias) with their undo; and a reboot and a halt (pfSense answers before "
        "it goes down; the box went away and came back, and a halted VM stays powered on "
        "until it is power-cycled).",
    ),
    "openwrt": MaturityInfo(
        _EXPERIMENTAL,
        "Every read is recorded on a real OpenWrt 25.12 in the project lab, "
        "with the router's values checked: summary, discovery, interfaces (MAC, MTU, counters), "
        "bridges, routing table, gateways, firewall rules, port forwards, source NAT, DHCP "
        "leases and static hosts, DNS overrides, ARP and NDP tables, connections, services, "
        "system info, logs, packages and disk usage. WireGuard, OpenVPN and SQM reads are "
        "recorded only on a router without those packages (empty), so reads stay "
        "Experimental until those are recorded too.",
        # PARTIAL since 2026-12-07: write lifecycles recorded on that box; the WireGuard
        # and OpenVPN lifecycles since 2026-12-10 (test_openwrt_write_cassette.py).
        write_maturity=_W_PARTIAL,
        write_note="Proven on a real OpenWrt 25.12 (recorded lifecycles: created, read back, "
        "changed, read back and removed): firewall rule create, enable, edit and delete; "
        "port forward and source NAT create, edit and delete; DHCP static host, DNS host "
        "override and DNS domain override create, edit and delete; static route create, "
        "edit and delete, read back from the kernel; address set (alias) create, edit, "
        "disable and delete, IPv4 and IPv6, read back from the loaded firewall; the VLAN "
        "distribution's VLAN interface (with a firewall zone of its own), DHCP scope (with "
        "its DHCP rule) and subnet alias, created and retracted; WireGuard as the gateway "
        "page sends it (an interface and a peer created, read back, changed and deleted); "
        "OpenVPN (an instance changed, switched on and off and deleted; a create, a "
        "certificate or a server address refused with the reason, nothing changed). SQM "
        "and backups are implemented and unit-tested, with no real-device proof yet.",
    ),
    "onvif": MaturityInfo(
        # Reads stay EXPERIMENTAL although they are recorded (2026-12-09,
        # tests/adapters/test_onvif_lab_cassette.py, both lab Hikvision cameras through
        # their ONVIF service): this is the generic adapter, and Verified for it would
        # claim every vendor on the strength of one (the rule at the top of this file).
        # Writes PARTIAL since 2026-12-09: image levels, motion sensitivity and reboot
        # recorded on the same two cameras; PTZ and presets not proven. Before: EXPERIMENTAL.
        _EXPERIMENTAL,
        "Generic ONVIF. Proven on two real Hikvision cameras through their ONVIF service "
        "(recorded): device and system info, time, network, stream addresses, image "
        "levels, channels, OSD overlays, motion detection and events. Other vendors (Dahua, "
        "Axis, Reolink, Uniview and the rest) are not verified yet.",
        write_maturity=_W_PARTIAL,
        write_note="Proven on two real Hikvision cameras through ONVIF (recorded): an image "
        "level and motion detection sensitivity each changed, read back and put back, and a "
        "reboot. Not proven on hardware yet: PTZ and presets, and any other vendor.",
    ),
}


def get_maturity(adapter_id: str) -> MaturityInfo:
    """Honest maturity for an adapter id.

    The project validation record (this table) is authoritative. Anything not
    listed — including third-party plugins — is EXPERIMENTAL: VERIFIED is never
    assumed and can never be self-claimed.
    """
    return ADAPTER_MATURITY.get(adapter_id, MaturityInfo(_EXPERIMENTAL))
