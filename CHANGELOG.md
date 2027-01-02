# Changelog

All notable changes to FreeSDN are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Calendar Versioning](https://calver.org/) (`YY.MM.PATCH`).

FreeSDN is a Community Edition project maintained by its sole owner and
developer. Releases may contain breaking changes between versions -
**back up your data before upgrading.**

## [27.01.0-beta.10] - 2027-01-02 - Cameras that can move, serious faults closed, and pages for the keyboard

The tenth public beta of FreeSDN 27.01. Cameras that can move have their controls, a restore no
longer clashes with running jobs, and the pages work with the keyboard alone. It closes serious
security faults that somebody without an account could use to bring FreeSDN down or to keep
everybody else out. They gave nobody a sign-in, data or a device.
**Everybody on any earlier version needs this update: the 27.01 betas up to beta.9, 26.12.0,
26.11.3 and older.** If you cannot update today, let only your own network or your VPN reach the
web address of FreeSDN.

It is a beta: **back up your data before upgrading**, and report what you find.

### Upgrade notes

- **No database migration and no new setting since 27.01.0-beta.9.** Coming from an older
  version, the upgrade notes of the betas below apply as well.
- **Edge agents need no update.** Version 1.0.7 works with this server.
- **pfSense: look for a rule with an IPv6 address that is marked IPv4.** An earlier version may
  have made one, as a firewall rule or a port forward. While it is there, pfSense loads no change
  of its rules, and its system log says "There were error(s) loading the rules". Delete it, and
  make it again with this version if you need it. A rule whose description ends in a backslash
  does the same: take the backslash out. So does an alias named like an interface in capital
  letters: delete it, and make it again with another name.
- **OPNsense and pfSense: look into the system log once.** A recent line "There were error(s)
  loading the rules" names an entry that the firewall refuses, and until it is corrected or
  deleted, no change of its rules is loaded. Without such a line there is nothing to do.
- **OPNsense: look for a port forward for IPv4 and IPv6 that holds an address.** OPNsense shows
  its version as IPv4+IPv6, and its source, its destination or its target is one address or one
  network, not an alias. While it is switched on, OPNsense loads no change of its rules. Delete
  it, and make it again for one version.
- **OPNsense: look for an alias named `lan`, `wan` or `opt1`, like an interface, or like an
  interface group of your own.** OPNsense then reads that name in its rules as the alias, and may
  load no change of its rules. Give the alias another name, set the source or destination of each
  rule that names it back to the network of the interface or group, and delete it. After the new
  name, such a rule lets in only what the alias holds until it is set back, so do both steps one
  after the other.
- **OpenWrt: run `fw4 check` on the router once.** When it ends with "Ruleset passes nftables
  check", there is nothing to do. When it reports an error, an entry is saved that the router
  refuses, and no change of its firewall is loaded. Correct or delete that entry.
- **Alert mails and chat messages** say what was measured in words, such as "CPU usage is 93%
  (threshold: > 90%)". A script of yours that looks for the old text needs the change.
- **API, stricter requests:** a request of more than 64 KB without a valid sign-in, API key or
  agent key answers 401. An Omada 6.3 reboot schedule that names `nextExecute` is refused. 0 in
  the rate limit of a switch port means "no limit" for that direction. While a controller takes
  no more logins, the answer is 429 instead of 502.

### Security

- **Somebody who is not signed in can no longer bring FreeSDN down.** What it takes from a caller
  whom it does not know yet is limited now, in the web server and in the server itself, and every
  upload checks who sends the file first: the setup code for a first restore, the sign-in and the
  role for all others. Please update.
- **Somebody who is not signed in can no longer keep everybody else out.** A caller whom FreeSDN
  does not know yet can take up only a small part of the server at a time now.
- Requests that change something are checked against forgery for every plugin. A plugin can no
  longer be named `ws`.

### Changed

- The records of failed sign-ins and of security events keep up to 500 characters of the name
  that a browser gives itself.
- A request of more than 64 KB to the API needs a valid sign-in, API key or agent key, and
  answers 401 without one. A signed call to a plugin may be larger, as before.
- A request whose first 64 KB, or all of a shorter one, do not arrive within 20 seconds is
  ended with 408. An upload may take as long as it needs after that.
- At most 500 connections of the live updates and the edge agents from one address, and 1,000
  for a server process, may be open before their sign-in. Pages and agents sign in as soon as
  they are connected, and try again when they are refused.
- An answer of the health checks (`/health` and `/health/ready` of the API) can be a second old.
- The Storage page says Beta instead of Experimental. Every read and every change FreeSDN
  offers on TrueNAS is recorded on a real TrueNAS 25.10.8, and a backup kept there was saved,
  read back and restored. The badge names what is not covered yet: pool and dataset changes on
  physical disks and on other versions.

### Fixed

- **pfSense: a rule with an IPv6 address no longer stops all later rules from loading.** FreeSDN
  made every new rule an IPv4 rule. pfSense stored it with the IPv6 address, loaded no change of
  its rules from then on, and FreeSDN said that each one was applied. A new rule takes the IP
  version of its address now, on OPNsense too, which refused such a rule. A rule or a port forward
  for pfSense that mixes IPv4 and IPv6 is refused before anything is written, also when an edit or
  a pending change would make it one.
- FreeSDN refuses a rule on a pfSense whose description ends in a backslash, and says why.
  pfSense saves such a rule, but loads no later change of its rules until it is gone; FreeSDN
  called each of them applied.
- FreeSDN refuses an alias whose name the firewall uses for something of its own, and says why:
  on a pfSense the name of an interface in capital letters, on an OPNsense `lan`, `wan`, `opt1`
  or the name of an interface group. The firewall saves such an alias, but may then load no later
  change of its rules; FreeSDN called each of them applied.
- FreeSDN refuses a port forward on an OPNsense that is for both IP versions and holds an address
  of one of them, and says why. OPNsense saves such a forward, but loads no later change of its
  rules until it is gone; FreeSDN called each of them applied.
- FreeSDN refuses four more things on an OPNsense that it saves and its firewall cannot load, and
  says why: a rule for IPv6 ICMP that is not for IPv6 only, a port forward whose target is `any`,
  a tag or pool option that the firewall cannot use, and a source NAT for IPv6 to an interface
  group. Until such an entry was gone, OPNsense could load no later change of its rules.
- FreeSDN refuses the same kind of entry on a pfSense: a port forward of a range that would end
  above port 65535 at its target, an ICMP type or a gateway that does not fit the IP version of
  the rule, a port alias without a port as the port of a rule or as the outside or source port of
  a port forward, NAT reflection in proxy mode to a port alias that begins with the name of a
  service, and a VLAN named like an alias in capital letters. Until such an entry was gone,
  pfSense loaded no later change of its rules, or left the rule out.
- **An alias of addresses can no longer become an alias of ports, or the other way round,** on an
  OPNsense or a pfSense. The firewall could not load the rules that use it. FreeSDN says to make
  a new alias instead.
- **OpenWrt: FreeSDN no longer saves a firewall entry that the router cannot load.** One such
  entry was enough, and the router loaded no later change of its rules. It could be an alias
  named like a word of the firewall, such as `vlan`, a name or description that is too long, a
  range that ends before it begins, a network like /33, an unknown protocol or a limit of 0.
  FreeSDN refuses it now and says why. When the router refuses an entry for another reason,
  FreeSDN puts back what was there before. Pending Changes shows the reason too.
- **A new installation can be restored from a full backup of more than 50 MB.** Such a file
  (`.fsdnvault`) can have up to 200 MB, but the web server stopped a first restore at 50 MB
  without a word, and the server at 64 MB. The message for a file that is too large names the
  limit now.
- **A backup needs less memory, and says when there is too little.** A
  very large one could end the server while it was written. It is refused before that now, with
  the memory it needs, the memory there is, and the setting to raise. Opening one says the same.
- **Firmware files of more than 50 MB can be uploaded,** up to the 500 MB that were always
  announced. The web server refused them. The file is written to its volume as it arrives, no
  longer kept in the memory of the server. It is refused before it is read when the volume has no
  room for it, and it does not stay there when its entry could not be made.
- A page no longer shows the state of a device from before a change that FreeSDN has just made.
  While a poll had the device, the page's list came from memory: the change was missing, and
  most pages did not say so. It waits for the device now, up to 15 seconds. Except on the
  gateway pages, which say how old an answer is, one older than 15 minutes comes from memory
  only when that wait was in vain; it could be a day old. The lists
  of MikroTik and OPNsense and the overview of a Proxmox cluster, which are kept for up to 30
  seconds, are read again after a change too.
- A change to one item of a device is refused when its ID is not a valid one. It could have gone
  to the whole list.
- The system log of a Proxmox node is never kept in memory, like the other logs.
- An OpenVPN config for a client that names no server is refused when it is saved, and one that
  holds only blanks counts as empty. Both were kept, and the tunnel never came up.
- The API reads a configuration export that an editor saved in UTF-16, or with a mark in front.
  It was refused as an invalid `.fsdn` file.
- A plugin with a route that cannot be built no longer breaks the pages of other plugins. The
  route is left out, and the log names it.
- Names in an SLA report as PDF keep their letters: Polish, Czech, Hungarian, Turkish, Romanian,
  Vietnamese, Greek and Russian ones came out as black boxes, and a Korean name was left out. A
  character that no font has, such as Hebrew, Arabic or an emoji, is a question mark.
- The audit log's export takes the search and the site of its page (`search` and `site_id` of
  `POST /api/v1/audit/export`). The file held the rows of all sites and all words. Its CSV has
  the name of the resource too, in a new column `resource_name`.
- Files that the server names with a time say that it is UTC, with a Z at the end: the exports
  of the audit log, the logs, the security data and the configuration, backups, the saved
  configuration of a device, clips and evidence.
- A formula in the CSV files of the logs, the audit log, the security data and the SLA report is
  text also when a blank or a semicolon stands before it, or when its sign is in the full width
  that a Chinese keyboard types.
- A server process that was just started did not answer for up to 2.6 seconds with 1,000
  devices, and on Pro and Max one is started every 1,000 requests. It read all devices and their
  firmware
  first; a worker does that now, at most once in 15 minutes. The first request to a late
  address, such as `/metrics`, waited 1.9 seconds for all routes to be built; the start does it.
  And a regular clean-up of memory stopped each process for half a second now and then. It
  leaves out the program itself now.
- With two or more server processes (Pro and Max) nobody answered for up to 13 seconds every few
  thousand requests. The processes are replaced after 1,000 requests each, and as they share the
  work evenly, all left at the same time. They leave one after the other now, and only while the
  others answer.
- The switch list and the PoE page took two and a half and three seconds with 1,000 devices and
  12,000 ports. They read only what they show of a port now, not whole ports with all that was
  stored of them.
- A restart of the database no longer signs everybody out. While it was away, the renewal of a
  sign-in was answered like a wrong one, so every open page went to the sign-in form and what
  was typed there was gone. It answers "try again in a moment" now, and the pages stay as they
  are.
- A firmware schedule refuses a time zone, a time or a day that does not exist. An unknown zone
  was saved and the schedule then ran on UTC, hours off. A monthly schedule on day 29, 30 or 31
  runs on that day, or on the last day of a shorter month; it ran on the 28th.
- An export says when a list is cut. It stopped at 10,000 rows of each kind without a word, and
  a network of 500 switches has more ports than that. Up to 100,000 ports are in the file now,
  with their speed, which was always empty.
- The Switches page holds up with many switches: with 451 of them and live events a slow phone
  stopped for seconds at a time, because every switch was drawn again with each reading.
- Configuration templates (500 at most) and the daily camera reports (the newest 60) say when
  they show only a part of the list.
- Large counts carry a thousands sign on more pages, such as the dashboard, devices, network and
  switches, and pages that ask the same question under live events share one read.
- A Proxmox, TrueNAS or Omada controller that stopped answering could keep its old status for
  hours, and the alert that a controller is unreachable, or back, was not sent. The monitor of
  that controller took the turn of the status check after every pause. The status check asks
  first now, the two wait for each other for up to 15 seconds, and the status follows within a
  few minutes.
- A failed backup or download says when the storage gave no answer, or when its certificate was
  not accepted. It only said that the backup had failed.
- Logs: a TrueNAS whose certificate is not checked is named once for each process instead of on
  every connection, a FreePBX whose sign-in fails is no longer called reachable, and a broken
  connection to UniFi or OPNsense always has a reason.
- A login limit no longer replaces the reason of a controller in the state "Error".
- UniFi: an account that may not read one part of the console no longer logs in again for each
  such read.
- The webhook event `discovery.failed` has the reason `LoginLimit` when the device took no more
  logins for now. The next run asks again.
- A list on a page keeps up on a busy network. With live events arriving all the time, a list
  that needed more than two seconds to load was started again before it was ready and kept its
  old rows. A running read may finish now, each list is read at most once in five seconds, and
  the last event always gets its read.
- **Pages with thousands of rows no longer freeze.** The PoE ports of a site with 300 switches
  were all drawn at once: the page stood still for two to three seconds when it opened and while
  you typed in the search. It draws one page of rows now, and its columns can be sorted. The
  topology draws only what is in view with more than 150 devices or links; with 600 devices at
  one site the browser could end the tab.
- Alerts: "Active alerts" and "Critical" count every firing alert. They counted only the rows
  that the page had read, at most 200. Where a list is cut and nothing counts the rest, the
  figure has a plus.
- A PBX with more than 500 extensions or ring groups says that the list holds only the first
  500, and the camera review says beside its tabs that it looked only through the newest events.
- A download that the server refuses says why, and so does the restore window when a backup
  cannot be read. Both showed a general sentence only.
- Spanish and Chinese: one word for one thing in 106 more texts, among them health, snapshots,
  acknowledged alerts and the camera wall.
- **UniFi: the server no longer uses up the logins of the console.** A UniFi OS console takes
  five logins a minute from everybody together, and refuses the rest. Every job of FreeSDN's
  server logged in and out again, four times in each round of polls, and each server process
  with a page open came on top. When they fell into the same minute, the console refused the
  last ones: a poll was left out, or a page said that it has to wait. A process of the worker
  now goes on with its session from one job to the next, asks the console first whether it still
  holds, and logs out when the process ends. Pages, a connection test and changed credentials
  log in as before.
- A console that takes no more logins for the moment is no longer marked as failed. A new
  console got the status "error" and its devices were not looked for, a connection test set
  "disconnected", a search for devices reported a failed sync, and the status check called the
  console unreachable until the wait was over, up to 15 minutes. The status stays as it was
  now, and FreeSDN asks again when the console takes logins. The pages of storage, switches,
  access points and devices say so too, instead of "Controller error". In the API their requests
  are answered with 429 and that reason in such a minute; it was 502.
- **A TrueNAS that a backup storage location is on is not deleted**. It went without a
  word: a schedule there failed on every run, and the backups on it could be neither restored
  nor deleted. Now the answer names the location, which has to go first.
- **Many backups to one TrueNAS in the same minute all arrive**. TrueNAS takes 20 logins
  in a minute and refuses the others, and FreeSDN logs in for each step of a backup. So when
  about seven or more ran at the same time the later ones failed, and a scheduled one was tried
  again on its next day only. A scheduled backup waits for the next minute now. The page says
  what it is instead of "review storage access", and it no longer offers to forget a backup that
  TrueNAS was not asked for. A status check in such a minute called the appliance unreachable,
  and a connection test called it disconnected. When more schedules are due than one run can
  finish, the next run a minute later takes the rest; one that was cut off counted as done.
- A backup whose dataset was removed on TrueNAS is reported as missing on the storage, and one
  in a locked dataset as locked. The message was "Backup archive is empty or exceeds its size
  limit".
- **Hypervisor and Storage:** an answer that comes when another cluster or appliance is shown
  leaves the page alone. It opened "Pending changes" of the one shown, where the change is
  not, and on the Hypervisor page it could close a window that had been opened for the other
  cluster. The message there names the cluster it is about. The restore window starts empty when
  its cluster was removed; VMID, node and store were carried over.
- Camera wall: the arrow keys move in the recording while you are in the controls of a replay.
  They turned the page of the wall.
- **A rate limit for one direction of a switch port takes the other one off**. The port
  window says that 0 means no limit. That 0 was left out of the request, the answer was "saved",
  and a limit that the controller had for that direction stayed. In the API, 0 in `ingress_rate`
  or `egress_rate` means no limit that way too; it was refused.
- **A moving camera stops when you leave:** after you let go of a PTZ button, the stop reaches
  the camera also when you close the tab or open another address at that moment. The browser
  dropped it, and a Hikvision camera moved on to the end of its range.
- **Bounce port on an Omada switch is one request, and the page asks first**. The page
  sent "off", waited and sent "on": closed in between, it left the port off, and a port that
  somebody had switched off was on afterwards. The server does all of it now, tries again when
  the port does not come on, says so when it stayed off, and refuses a port that is switched
  off. New route: `POST /api/v1/switches/{id}/ports/{n}/bounce` with `{"force": true}`.
- **The port window of a switch saves everything in one change**. It sent up to seven
  requests, and after a refusal or a closed page the port could have a part of the settings.
  `PATCH /api/v1/switches/{id}/ports/{n}` takes `port_isolation`, `rate_limit` and
  `storm_control` too. "PoE off" for a port that has no PoE is refused with that reason. The
  page said "saved", and nothing was sent.
- A camera that nobody stops is stopped by the server. A Hikvision camera moves until it is
  told to stop, and a browser that crashed, a lost network, an API call or an automation rule
  without a stop left it turning. Now the server sends the stop 15 seconds after a move when no
  other command followed, and at once when FreeSDN itself is shut down meanwhile. A trip to a
  preset and a patrol are not cut short. ONVIF cameras got a limit of 5 seconds with the move
  before and keep it. This stop was not tried on a real moving camera yet, only against a
  simulated one: that test comes with the next beta. Until then, look at the picture after a
  move.
- **New entries stay with the site they were typed for.** When that site was removed while the
  form was open, a new phone, PBX system or phone template went to the oldest site, and so did
  the phones a search found. A switch profile and a correlation run went to all sites; with one
  site left, a new VLAN or Wi-Fi network went to that one. Now the form asks for a site or
  closes, or the server refuses the removed one. What was typed into an alert rule or a new
  recorder stays.
- A site that was removed takes nothing new: an administrator could still add an incident, a
  door, a phone scan or a correlation run to it, for example from a form that was open when
  somebody removed the site.
- After Ctrl-C while `install.sh` or `scripts/start.sh` replaced the containers, the next run
  brings the stack up. It ended with "The stack did not start" or "up failed", or one service
  stayed down, and only the run after it went through.
- **Hypervisor with more than one cluster:** every window of the page names the cluster it
  works on. The tabs Tasks, Storage and Monitoring stay on the node they show when the nodes
  come in another order.
- **Storage page:** it stays on the TrueNAS appliance it shows. A window of an appliance that
  was removed staged its change for the next one, where it waited in Pending Changes.
- **Camera wall:** the red frame of an event goes with its camera and ends after ten seconds.
  When the cameras on the wall changed meanwhile, it stayed for good, on the camera that got
  the tile.
- **Camera wall:** a replay ends when another camera gets its tile. The recording of the camera
  before played on under the new name. A replay closed while its clip was still loading no
  longer opens again by itself.
- **Long lists stay on screen while their next page loads,** paler, and the keyboard focus
  stays on "Next": cameras and their events, logs, security events, the audit log, firmware,
  the marketplace and the AI call log. With more than 100 cameras, "Previous" in the card view
  goes to the last cards of the hundred before. It went to the first ones.
- **Camera wall and detection areas with the keyboard.** A chosen camera got into a tile of the
  wall only by dragging it there, and the replay of the last minutes was in a menu of the right
  mouse button. Each tile has a button for that menu now, and the menu offers the other cameras
  too. The points of a line, an area or a privacy mask can be set, moved and removed with the
  keys.
- A power cut while the images of one tier were built is also seen when you go on with another
  tier. Lite, Pro and Max build the same images from one cache, and `install.sh` looked only
  for the note of its own tier.
- **Pages keep the keyboard focus.** After the last page of a list, an arrow key along the tabs
  of Firmware or Hypervisor, or the closing of a window such as "Adopt device", nothing on the
  page had the focus. It stays where it was, or goes to what is next to it.
- **More can be read and reached without a mouse.** The buttons of the camera display wall hid
  after three seconds, and the Tab key went through them unseen. The charts and the notes on
  the Modules page had no name for a screen reader, and the figures of the log chart showed
  only under the mouse: the arrow keys go along its bars now. On the sign-in page the password
  follows the user name. "Forgot password?" stood between them.
- **Zoomed pages and low windows:** the top bar no longer covers the field or button that has
  the focus, and the list of notifications and the choices of a field stay inside the window.
  The head of the Storage page follows a large font size set in the browser.
- **Tables at a width of 1440 pixels:** the buttons at the right end no longer cover figures.
  On Roles, 14 users read as 1, and on SLA breaches the start time lost its end. A text that
  does not fit into a field ends in "…".
- **A good state is green** on eight more pages and tabs, such as the gateway monitoring and
  the storage locations. It had the blue of a plain label. The axis texts of the charts can be
  read in the dark theme.
- **Texts:** the hints beside the certificate check of Proxmox, TrueNAS, a PBX and other
  devices say what is lost when it is off. Spanish has one word for a device that is offline
  and Chinese one for blocking a client. Several stood for the same thing.
- `install.sh` goes on after five minutes at most when a network drive of the machine does not
  answer. Before it starts the new version it waits until the images are written to the disk,
  and that wait had no end on such a machine.
- **UniFi without UniFi OS: a wrong password is told as such.** A self-hosted Network
  application refuses it with another answer than a console. The connection test said only that
  the operation failed, and FreeSDN sent the refused login again with every check. It waits
  longer after each refusal now, as with a console.
- Alarms of a self-hosted UniFi Network application of version 10 are read. FreeSDN asked for
  them only at the address of older versions.
- **Cameras:** saving the stream key of a camera or recorder, or the settings of the plate
  reader, no longer loses a preset or a reading that was stored at the same moment.
- When a device refuses a change and repeats a password or key of it in its answer, that part
  is hidden in the reply, in Pending Changes and in the server log.
- API: sending a message from a template without one of its values is refused with 422, and the
  answer names the value. It ended as a server error.
- A pattern rule stored by an older version with a count or a time window that is no number is
  shown as paused, with the reason. It was never counted, and the page showed it as active. In
  the API its `paused_reason_code` is `pattern_unreadable`.
- Omada: a refused SNMP community or password says what the controller wants: at least 10
  characters, with letters, numbers and symbols, and no character twice in a row. It said
  "error -30105".
- **Cameras: a camera that can be moved gets its PTZ controls.** A PTZ camera that was added by
  hand, also with the type "PTZ camera", had no controls on its page, and neither had many
  imported ones. Every PTZ request was refused: only a change through the API could switch them
  on. A camera gets them now when it is added with the type "PTZ camera" or is changed to it.
  So does a single Hikvision camera that answers that it can pan and tilt or zoom, also one
  that was added before, and a single ONVIF camera that names a PTZ configuration when it is
  imported. For any other, such as one behind a recorder, the switch is on the camera's page.
  What you set there stays.
- A Hikvision camera shows only the PTZ controls it has, such as zoom alone, and the page says
  so when it has none.
- **Recorder page:** it shows the clock of the recorder as the recorder tells it, with its
  offset from UTC. It showed your local time beside the recorder's time zone.
- A part of a call that the PBX reported after its first part had been imported, as after a
  transfer, is kept in the call history. It was taken for the first part, whose id it has.
- API: a new reboot schedule for Omada 6.3 that names `nextExecute`, or a change that sets
  another one, is refused before anything is sent. The controller works that time out itself,
  and the schedule it had made was told as a failure.
- **VLAN drift: an event is open again when "Re-apply canonical" put nothing back.** It was
  closed as soon as the distribution was queued. When that failed or was refused, no event was
  open until the next check, up to 15 minutes later.
- **Messages that sent you to a restart name what helps.** A changed env file is read only when
  the containers are made again, by `install.sh` or `docker compose up -d`. The messages about
  read-only mode, about mailing reports, about a full backup with another key and about the
  networks of cameras said to restart. The hint about the certificate of an Omada controller
  now also says what is lost when the check is off.
- **OpenWrt and TrueNAS: a refused change says why.** The page and Pending Changes named only
  an error class. They show the router's answer now, and the reason of TrueNAS, such as
  "[EEXIST] ... already exists", also when a scrub, an upload or a new pool fails in its job.
- A restore and the import of a configuration file no longer clash with a job that writes the
  same devices at that moment: a status check, the sync of a controller, the report of an
  agent's scan, or the deletion of a controller. Each held rows the other waited for, and the
  database ended one of them: a section of the restore was reported as failed, or the other job
  was left out until its next run.
- The same goes for a gateway saved or deleted during a restore, the rollback of an import, and
  the checks of Proxmox clusters and storage systems. When a restore stops the setup or the
  removal of a site-to-site tunnel, FreeSDN says so and undoes the side that was already
  changed.
- Details of a device that change while FreeSDN waits for its controller are kept. The sync
  wrote them back as they were before.
- The import of a module with several kinds of devices no longer clashes with a status check of
  the same devices.
- **An alert says what it measured in words:** "CPU usage is 93% (threshold: > 90%)" or "The
  device is offline". Mails and chat messages said "device.cpu_usage is 93" and "device.status
  is 0". Metrics that you send in yourself keep their names.
- A UniFi controller whose address leads to a web server without a UniFi login page is told as
  not reached, with a hint to check the address and the port. The connection test said only
  that the operation failed.
- `install.sh` also finds a Prometheus configuration whose path follows `--config.file` as a
  word of its own in your Compose file. It looked only at `--config.file=<path>` when it
  checked for target searches that FreeSDN no longer builds in.
- Saving a MikroTik firewall or NAT rule, or a user, without a change says that nothing was
  changed. The window closed without a word.
- In the form of a pattern rule that has no time window of its own, the window follows the
  check interval until you type one. It counts over that interval, and the form went on showing
  the one it was opened with.
- Newer OpenTelemetry libraries (1.48.0) in the builds of Caddy and Prometheus.
- **A request that arrived while a server process was being replaced is answered.** The process
  that left closed connections before it had read them, new ones and those that the web server
  uses again, and the page showed an error.
- **A signed call to a plugin works with the four headers that the docs name.** It was refused
  as a possible forgery, unless it had an API key or a Bearer header too. A slash too many or
  too few at the end of its address does no harm any more.
- **A change that the web server answered in place of FreeSDN says that it may have been made.**
  This happens when the server stops in the middle of it, or takes too long. The page said "try
  again shortly", and a second try could make a second entry. The lists are read again now. The
  same goes for a password, a profile, a second factor and a sign-in provider.
- A network typed with its mask, such as `10.0.0.0 255.255.255.0`, is read as one network.
- A number too large for a browser, such as 1e400, is named with its line. It was sent as empty.
- The window of a configuration import can be closed with its buttons while the server does not
  answer. The page says then that the import may be done or not.

## [27.01.0-beta.9] - 2026-12-30 - Old history cleaned up, and an empty list is no longer an all clear

The ninth public beta of FreeSDN 27.01. Old history is cleaned up after one year, an empty
list no longer looks like an all clear, and a refused change tells you more on more devices.
It is a beta: **back up your data before upgrading**, and report what you find.

### Upgrade notes

- **No database migration since 27.01.0-beta.8,** and one optional setting,
  `HISTORY_RETENTION_DAYS` (below). Coming from an older version, the upgrade notes of the
  betas below apply as well.
- **Webhooks and automations on `device.status.changed` get more events.** The event now also
  comes for firewalls, phones, recorders and Proxmox hosts. To keep a rule to one kind of
  device, add a condition on `device_type` (`switch`, `access_point`, `firewall`, `voip_phone`,
  `nvr`, `hypervisor`). Alert patterns and incident rules that count this event count these
  devices too. The upgrade itself and a restart send nothing for them.
- **Automation rules that send a webhook to an address of their own** send it there after the
  update. Until now it went to the webhook of the organization. An address on your own network
  has to be listed in `NOTIFICATION_ALLOWED_HOSTS`.
- **Automation steps that search firewall alerts:** take `is_acknowledged` out where it is set,
  and expect a failed step where there is no OPNsense. It said "no alerts" before.
- **Room on the disk:** the update needs about 15 GB of free disk on Lite and 21 GB on Pro while
  it builds. The installer warns below 20 GB on Lite and 25 GB on Pro and Max.
- **Your own targets in `docker/prometheus/prometheus.yml`:** a search in a cloud or a cluster
  (AWS, Azure, Kubernetes, Consul and others) is no longer built in. Change the file before you
  update. The installer stops before it builds and says so; built by hand, that Prometheus would
  not start.
- **Camera groups: an account limited to sites can rename only its own groups.** It changes the
  name, description, color and icon of a group when every camera in it is at one of its sites. A
  group that also holds cameras of other sites is renamed by an administrator of the
  organization. Making a group, also an empty one, and changing the own cameras in a shared
  group stay as they were.
- **Cameras: evidence holds and exports to make again.** This is about Hikvision recorders, and
  others that speak its API, whose clock follows daylight-saving time. A hold or an export that
  was made after the clocks changed, for footage from before that, holds the footage of one hour
  off. For the last change that is each one made since 1 November 2026 (in Europe since 25 October)
  for a time before that day. The update does not change them: a clip that was saved
  stays as it is. Make them again while the recorder still has the footage, and compare the clock
  in the picture before you delete the old ones. Footage from after the change is right, and so
  is everything from a recorder whose clock never changes.
- **API, stricter requests:** `POST /firewall/gateways/{id}/source-nat` needs the `interface`, a
  staged update or delete needs its target, and a preflight for a change the gateway does not
  have answers 400 instead of "safe". An unknown site, gateway, template, reservation or DNS
  record answers 404. A DHCP scope with another subnet mask than its VLAN answers 422, and a
  second reservation of an address or a device in a VLAN, or the same DNS record twice, 409.
- **Reports, notifications, runs and resolved alerts are deleted after one year.** They were kept
  for good. The first clean-up runs in the night after the update, at 3:40 UTC, and deletes older
  SLA and camera reports (an SLA report with its file), notifications, runs of automations,
  connections and scheduled scans, and resolved alerts. To keep them longer, set
  `HISTORY_RETENTION_DAYS` before you update, up to 36500 days. Open alerts, incidents, the audit
  log and evidence are never deleted by it. The values measured for a service level stay about
  three months longer than its reports. Each night takes up to 50,000 rows of a kind, so a long
  history goes in several nights. A report with a mail still to send stays, and so do the last
  scan runs of an agent.
- **LDAP: an account from before 27.01.0-beta.8 is checked once.** At its first sign-in since
  then, the email address of the account has to be the one in the directory. Where they
  differ, the sign-in is refused and the log says why; give the account the address of the
  directory, or delete it if it was somebody else's.
- **API: `POST /network/devices/{id}/reboot` needs `confirm=true`,** as `POST /devices/{id}/reboot`
  does. Without it nothing is rebooted, so a script of yours that calls it needs the change.
- **API, other status codes:** 409 for deleting a RADIUS profile that a controller uses without
  `confirmed=true`, for a new address of a webhook operation, a plugin or a NetBird connection
  without its secret, for switching off a second factor that is off, and for cancelling a task of
  an agent when the task has finished. 400 instead of 409 when the import of a single camera
  fails: 409 now says only that FreeSDN has it already. 422 for the switch of a backup schedule
  without `is_enabled`, and of a firmware schedule with any other field, for null where a value
  is always there, and for another VLAN ID or site of a VLAN under Firewall > Orchestration. 501
  for what a type of controller does not have. 502 for a Proxmox or VPN gateway that does not
  answer. `unread_voicemails` of a phone system can be null.

### Security

- **The credential test of Discovery sends a login only once.** A port that had answered over
  HTTPS, or whose certificate was refused, got the same login again over plain HTTP, readable on
  the network.
- **A login inside an address is hidden in stored configurations.** An address such as
  `https://user:password@host` in a template, a profile or a device's own settings was readable
  in the versions of a configuration, in their comparison and in the resolved, desired and
  running one, also for a viewer. It is hidden whole now. A comparison says that a hidden value
  changed, and nothing more.
- **Module settings hide what may be a secret.** They are free text. A hidden value that is sent
  back keeps the stored one, and a setting is removed by sending null.
- **An empty password is no longer sent to a device as the new password of a login.** MikroTik
  took it for a login without one, and whoever approved the change saw only asterisks. Leave the
  field out to keep the password the login has.
- **A plugin with a route that would answer without a login is refused at the install, with
  the reason.** The login check covers only the HTTP routes of FastAPI: not a WebSocket route,
  and not one made with `add_route` or `mount`. An installed plugin goes on without such a
  route. No plugin of the FreeSDN catalogue has one.
- **A stored secret does not go to a new address.** Whoever changes the address of an automation
  webhook, a plugin or a NetBird connection has to enter its secret again in the same step. An
  administrator who cannot read the secret could have it sent to a server of their own.
- **LDAP: a new colleague no longer gets the account of somebody who left.** Accounts were
  bound to a person's name in the directory. One that was not used since 27.01.0-beta.8 went
  to whoever had that name at the next sign-in, with its role. An entry made after the
  account was last used is now another person's.
- **A secret copied out of the database into a notification setting stays hidden.** Versions
  before 27.01 took such a text; after the update it was opened and shown. Using it took a
  copy of the database.
- **Text in an alert rule can no longer keep the server from starting.** Three rules with a
  text that looks like an encrypted value were enough on an installation that had no device
  login stored.
- **A huge SNMP trap is stored only in part.** Whoever is in the network could send traps of
  64 KB in a row and fill the disk. Up to 16 KB of its variables are kept, one that does not
  fit is left out, and the entry says how many are missing.
- **An agent is not sent past a cloud metadata address.** A scan of a network or a range that
  has one inside is refused; name the addresses before and after it.
- **An agent makes devices only in its own site.** At a site that adopts known devices by
  itself, a report from an agent of another site now waits for a person.
- **One slow reader does not keep the agents from their update.** One person or one agent
  had all eight places for downloads of agent releases if it asked often enough. It has
  four at most now.

### Fixed

- **Hypervisor: an open window stays with the cluster it was opened for.** With two or more
  Proxmox clusters and none picked, the page showed the first one of its list. When another
  cluster became the first, for example because somebody added or renamed one, the page changed
  to it, and a window that was open sent its action there. The page now keeps the cluster it
  shows, and what you confirm goes only to the cluster it was asked for.
- **Hypervisor: an open "Prune backups" window stays with its store.** With two or more backup
  server stores and none picked, the **Backup Server** tab showed the first one that Proxmox
  named, and that order can change. The open window changed with it and staged the prune for the
  other store. The tab now keeps the store it shows, and the window closes when the store or the
  node changes.
- **Flower, the task monitor of Pro and Max, no longer runs out of memory.** It remembered the
  last 100,000 tasks, more than its memory limit holds. On a server with a dozen devices it was
  stopped by the system about once a day and started again with an empty list. It now remembers
  the last 10,000.
- A controller of type Grandstream is no longer shown as connected. FreeSDN talks to each phone
  by itself, under **VoIP**, so nothing was ever contacted through such an entry, and its test
  called any address successful. The test now says so, existing entries turn to "disconnected"
  with that reason, and new ones are refused. The setup wizard offered them until
  27.01.0-beta.8. You can delete such an entry; the phones under **VoIP** do not depend on it.
- Background jobs that write the same devices take them in one order now. The import of a module,
  the status pass and the check for silent devices took them in different orders, so with two or
  more Proxmox nodes or recorders the database could stop one of them ("deadlock detected" in the
  log). That run was lost, and the next one repaired it.
- The setup wizard now says why its connection test failed. It named the server's log for every
  failure, a mistyped password too. It gives the same answers as the controller pages: the login
  was refused, the host does not answer, the certificate is not trusted.
- A login that Proxmox refuses is told as one. It was told as a host that cannot be reached, or
  with an API token as a general failure. An account without rights on MikroTik and pfSense was
  told as a host that cannot be reached, too. A TrueNAS system that does not answer in time no
  longer reads "An unexpected error occurred", and an ONVIF camera whose port is closed is no
  longer told as a refused login when its name or port has "401" in it.
- Right after adding several controllers, the device sync could fail once with "deadlock
  detected" in the log. The devices came with the next sync. The regular sync also did its work
  twice.
- The README names the disk that an update really needs: 40 GB for Lite and 60 GB for Pro as a
  minimum. It said 20 and 40 GB. The update from 26.12.0 filled 36 GB on Lite and 45 GB on Pro,
  with Docker's build cache.
- A webhook or push message to a host on your own network that is refused now names the setting
  it needs, `NOTIFICATION_ALLOWED_HOSTS`. It said "blocked (SSRF)" also with the host in
  `WEBHOOK_ALLOWED_HOSTS`, which is for the webhooks under Integrations.
- The Prometheus image of the `metrics` profile is built without the service discovery for
  clouds and clusters (AWS, Azure, Kubernetes, Consul and others), which FreeSDN does not use.
  Building it takes 1.1 GB of memory instead of 6 GB. Static targets, files, HTTP and DNS still
  work. If your `docker/prometheus/prometheus.yml` uses another kind, the installer stops
  before it builds and says what to change, as that Prometheus would not start.
- A background worker whose first task ran into its time limit, as on a machine short of memory,
  failed every later task until it was restarted, while the status page said healthy. The part
  that could be cut off now runs when the worker starts.
- The installer builds one image after another when less than 10 GB of memory is free. It built
  all of them at once, and an update on Pro with 8 GB of memory, the documented minimum, ran
  out of it: Linux killed processes of the running FreeSDN. With less than 3 GB free, as beside
  a running Lite on 4 GB, it also compiles with one compiler at a time. The installer also says
  before the build when Docker's disk has little room for it.
- **A power cut while an update builds its images no longer leaves FreeSDN down.** Files that
  were just built could be empty after it, and Docker kept them in its build cache as finished.
  Every later run of `install.sh` took them from there, and the API did not start. The
  installer now sees that the machine was restarted during a build, and builds all images from
  the start.
- **UniFi: a self-hosted Network application of version 10.6 can be added.** FreeSDN tries the
  login of UniFi OS first. This version answers there that a login is required. FreeSDN took
  that for a wrong password and never tried the login that such a controller has. It does now,
  once. A login that is really refused still ends the test at once.
- **A site group or a device group whose name is in use** is refused with that reason. It ended
  with a server error.
- **Plugins: a plugin whose routes cannot be mounted** no longer keeps the others from starting
  with the API.
- **Cameras: importing a single camera says why it failed.** A camera that did not answer, or
  refused the login, "may already be registered".
- **Firewall page: the IDS/IPS and Logs tabs are gone, and so are the counts of IDS alerts.**
  They showed lists that nothing fills, so they looked like an all clear. A gateway's own tabs
  read its alerts and its log live. Old links open the Firewall page.
- **Adding a controller names the login it takes:** the API key and secret of an OPNsense, the
  API key of a TrueNAS in the setup wizard, and what every other vendor needs first. The port is
  filled in for the type: 8043 for Omada and 8443 for UniFi, with the port of their hardware
  beside it.
- **A failed connection test says what to do,** in the language of the page: a wrong login, a
  missing right, a refused certificate or a wrong port. It was an English sentence of the server.
- **A saved controller and a saved PBX take a new login.** The edit form of a controller had no
  field for it, and the settings of a PBX none for its API application.
- **The setup wizard offers only what it can add.** Cameras, phones and PBX systems are added on
  their own pages, and the wizard says so.
- **UniFi: the zone matrix shows the zones** and whether traffic between two of them is allowed.
  It listed every zone as "(unnamed)" with nothing beside it.
- **Omada functions that no controller we tested answers are gone from the pages:** top talkers
  and AI suggestions (Gateway Insights), BGP (Gateway Routing), the maintenance window (Gateway
  System), the SMS gateway (Gateway Hotspot), the session lists (Gateway Diagnostics) and IGMP
  snooping of a switch. Controllers 5.15, 6.2 and 6.3 refuse them the way FreeSDN asks, so they
  could only show an error. An old link to one of these tabs opens the page.
- **Voicemail: the page shows the mailboxes of every PBX with their new and old messages.** It
  always showed 0, with a note that FreeSDN does not import them yet. It says when the boxes were
  read, and warns when the last sync could not read them. The overview of a PBX shows the new
  voicemails, the last sync and the last contact, and the list says "Last contact" for what it
  called "Last synced".
- **A device that is off no longer shows its last uptime, processor load and memory** as if they
  were current. A controller says why it has no devices, and when its automatic sync is off that
  the state is the one of the last sync.
- **Alerts name what they are about.** The details give the device and the site with a link to
  each, and the health page shows the title and the message at full width.
- **Long names no longer push buttons out of sight:** on the dashboard, in the pending changes,
  the connection builder, organizations, VPN, logs and the topology, and in the bell, where a
  long title hid the button that dismisses it.
- **Network overview: firewalls have their own row.** They were counted as "Other". Analytics
  count a maker once when its devices spell the name in two ways.
- **Camera events older than a week show the time of day too,** and lists of alerts and storage
  give the exact time on hover.
- **Forms refuse an impossible address, mask, network or a name of spaces at the field,** before
  anything is sent. The forms of VLANs, sites, VPN and gateways check addresses, and more than
  twenty forms the name. A stored value that you did not touch is left alone.
- **Bulk actions take only the rows that are ticked.** After "Clear selection" or a finished
  action the ticks stayed in ten tables, among them alerts, alert rules, incidents, site groups
  and lifecycle. The next tick brought the earlier rows back, so a bulk delete could take them
  along.
- **A new API key or client secret is not lost by a click beside its window.** It is shown only
  once, and the click closed the window.
- **Discovery: more than 100 hosts can be adopted at once.** The server takes 100 in one request,
  so "Select all" on a longer list adopted none.
- **Sign-in and first setup say when the server is still starting.** It looked like a refused
  login. The LDAP sign-in takes the Enter key too.
- **Playback of several cameras goes on when the list of cameras could not be refreshed.** One
  failed refresh closed it.
- **Topology and VPN map:** the Backspace key no longer takes a device or a site off the map.
- **MikroTik and UniFi: rules and entries that the device made itself are marked.** They had
  buttons that could only fail: Edit and Delete on MikroTik, Delete on UniFi. The state of an
  IPsec tunnel is read again after Connect and Disconnect.
- **Smaller faults on the pages:** the export of the credentials saves what the filters show, not
  all of them. An account with the role Guest can be edited. An API key without scopes says that
  it has all rights of its owner. A second acknowledgement of an SLA breach no longer replaces
  who did the first one, and when. A Cloud-Init password is not sent again with the next save,
  and a linked clone is offered for templates only. A site takes an IPv6 subnet.
- **Firmware schedules: the switch says which state it wants.** When two people switched one off
  at the same time, one of them got an error.
- **Proxmox: a host that does not answer is named as the reason.** Fourteen reads, among them the
  cluster log, replication, updates and certificates of a node, answered with the name of an
  error class, and eleven of them as if the question had been wrong. Phones and PBXs say in
  words, too, why a connection failed.
- **Proxmox: the log of a task is shown up to 5,000 lines,** and says when it is longer. It ended
  at line 200, and the reason of a failure is in the last line.
- **An automation and the assistant see the alerts of a firewall.** The step "Search firewall/IDS
  alerts" looked in a list of FreeSDN's own that nothing fills, so it always said that there were
  none. It reads the newest alerts from the OPNsense firewalls themselves now, names a firewall
  that did not answer, and says so when there is no firewall whose alerts FreeSDN can read. A
  step that asks for acknowledged alerts fails with that reason, as only the list nobody filled
  had them: take `is_acknowledged` out.
- **The overview of a phone system says what it knows of the voicemails.** In the API the number
  of unread voicemails was always 0, and the page showed none; it is the number of new messages
  in the boxes the last sync read, and empty before the first one. "Last sync" was the time the
  phone system last answered; it is the last sync, and the other time has a name of its own,
  `last_seen`. The list of mailboxes says when it was read, or why the last sync could not read
  it.
- **VPN: a gateway that does not answer is named as the reason.** Reading a gateway's VPN
  servers, importing one and taking over its networks answered with a server error and no reason
  when the gateway could not be reached or refused the login. The answer gives the gateway's own
  reason now.
- **Cameras: the record of a changed camera setting and of a deleted evidence hold belongs to
  the organization.** When the account of the setup changed a picture, motion, mask, detection,
  recording or time setting of a camera, or deleted a hold, the audit log noted it without an
  organization, and the organization's administrators did not see the entry. The same account
  got "Internal server error" when it turned on browser notifications for camera alerts, and
  turning them off left them on.
- **Events: a firewall, phone, recorder or Proxmox host that goes offline or comes back** now
  sends `device.status.changed`, as switches and access points did. A webhook, an automation, an
  alert pattern or an incident rule on this event never heard of them, except of a recorder or a
  host that had not been seen for 30 minutes. A change is told once, within 15 minutes. A
  device that goes on and off in between is told with its last status, if that changed.
- **Cameras: a viewer who closes the low-latency picture** no longer leaves an error with a
  traceback in the log of the server.
- **SLA reports by mail: a schedule that cannot be saved** says in a sentence what is missing
  and where it is set. The page showed the name of the check, such as `delivery_epoch_required`.
- **Alerts: an automation rule on `alert.*` that asks for the name of the alert rule** hears
  that the alert is resolved, too. The event `alert.resolved` carries the name and the text of
  the alert now, as `alert.fired` does; tickets and webhooks have both.
- **Cameras: the first administrator can make evidence holds, groups, views and recording
  templates.** The account of the setup got "Internal server error" for each of them, on every
  installation; an organization administrator could make them. What that account did with a
  camera was also recorded without its organization: the organization's administrators did not
  see it in the audit log, and rules and webhooks for camera actions never started. All of it
  belongs to the organization now.
- **The credential test of Discovery reaches devices that speak plain HTTP only.** A device whose
  port keeps a TLS handshake waiting, as a camera does on port 80, was reported as "Connection
  failed". The test now asks such a port over plain HTTP, first without the login, and sends the
  login only when the device asks for one there.
- **The installer starts FreeSDN on a host with a strict umask.** A release unpacked or pulled
  under a umask such as 077 or 027 left its files readable by one user only. The containers run
  as users of their own, so Valkey could not read its settings and stopped again and again, and
  the installer said only that the stack did not start. The installer now opens the files of the
  release for reading and says how many. Settings with secrets, certificates and keys stay
  private.
- **Camera access: a deleted account is not listed any more.** The list of who may see which
  camera went on naming people after their account was deleted.
- **A camera or recorder that keeps the winter time zone in summer has the right clock.** Some
  Hikvision devices put their clock an hour forward and go on naming the UTC offset of winter.
  FreeSDN then showed the clock as an hour wrong, and footage from the other half of the year
  was looked for an hour off. Now FreeSDN reads the device's own rule for daylight-saving time.
- **An alert says which device it is about.** A rule with a limit raises one alert for each
  device, and all of them read the same, "device.status is 0", in the mail, the chat, the bell
  and on the page. The name of the device comes first now; the site's, for a reading of the site
  itself and for a rule that counts events. The message that an alert is resolved says which one
  it was. Alerts that are open already keep their text.
- **Switching a backup or firmware schedule off through the API:** a request that named the
  state in another way, like `{"enabled": false}`, was answered with "ok" and switched the
  schedule on. It is refused now, and the firmware route reads `is_enabled`.
- **MikroTik: traceroute works,** and a command that takes too long no longer makes the next read
  from that router fail.
- **WireGuard: a key that is none is refused** before anything is sent, for peers, servers and
  preshared keys. OPNsense took any text, and after the next start of its WireGuard no peer
  worked, the good ones neither.
- **A refused change says more on MikroTik, OPNsense and Proxmox.** They gave only the name of an
  error class. The router's own reason is shown now, and of OPNsense and Proxmox the reason they
  give, the missing right or the HTTP status, without the secrets of the change. An unknown id is
  a 404 in words.
- **Omada: a change that lacks a field names that field,** and an action on a device or client
  the controller does not know is reported as refused, not as "outcome unknown".
- **Switching something off through the API:** `{"enabled": false}` in the body of a firewall
  rule, an IDS rule or a phone's maintenance mode is read. It was ignored: a firewall rule or the
  maintenance mode was switched on, and an IDS rule was switched over. The same for `locked` of a
  recording. A request whose address and body do not agree is refused.
- **Source NAT through the API:** a request without an interface is refused. It made an active
  rule on WAN from any to any.
- **VPN through the API:** the Tailscale call that looks for devices in a network takes a
  network; the slash in it was a 404. A change of the type of a VPN connection is refused with
  the reason; it was answered as saved.
- **Gateway objects are checked when they are saved:** DHCP ranges and reservations have to be
  in the VLAN's subnet, a DNS record has to point to something its type allows and is there
  once, and names, purposes and the owners of a role map are held to what there is. What was
  stored before can still be edited.
- **Gateway lists:** DHCP scopes of deleted VLANs are no longer listed, and the lists of scopes,
  DNS records and suppression rules give up to 500 rows, and more with `limit` and `offset`. They
  stopped at 50.
- **MikroTik address lists** that are created switched off are off, and a list of ports is no
  longer made into an address list.
- **Cameras: footage from before the last change to or from daylight-saving time was an hour
  off** on a Hikvision recorder whose clock follows it. The timeline, playback, frames, exports
  and evidence holds asked the recorder with the UTC offset of today, also for a day in summer.
  FreeSDN now reads the recorder's own rule and uses the offset of that day. A hold, the
  manifest of an evidence bundle and the answer of an export (`X-Export-Recorder-Clock-Note`)
  say which one it was, and when the hour is doubtful; the player and the timeline say too when
  the recorder's rule could not be read. Holds and exports that were already made: see the
  upgrade notes.
- **Cameras: the playback address to copy on a recorder's page** has the times of the recorder's
  clock. It had them in UTC, and a player then showed another time.
- **Lite: the pages no longer stand still every 1,000 requests.** The only server process was
  replaced after that many, and for about 15 seconds nobody answered. It now goes on, and is
  replaced only when its memory comes near the container's limit (`API_MEM_LIMIT`), at most once
  an hour; requests that are being answered then get up to 30 seconds. With two or more
  processes, or a limit that is too small for this, everything stays as it was. A
  `GUNICORN_MAX_REQUESTS` in your env file still counts.
- **First setup through the API:** an organization made before the administrator is the one the
  administrator belongs to. The administrator had none, and could not add a site or a device.
- **Every page was walked on a phone, a tablet and wide screens, in light and dark, in three
  languages.** Tables no longer break a date over four lines or part a value from its unit,
  pagers and tabs fit a small phone, and names are readable beside their buttons.
- **A read that failed stays on screen while it is tried again.** The page went back to its
  placeholders, and the message with the button was gone.
- **Messages after a change say what was done.** Several said only "Success".
- **SLA reports: policies are ticked one by one.** One click in the old list dropped all the
  others.
- **Controllers and sites** say in words how many devices are online and how many are not. Two
  coloured numbers told them apart before.
- **Backups:** a note on a sound backup is amber, not red.
- **Keyboard and screen readers:** form errors and password rules are read out with their field,
  the focus goes into every dialog, and the arrow keys move between the two lists of
  notifications.
- **A Refresh button keeps the keyboard focus** while it reads, and 58 more places tell a screen
  reader that a read failed.
- **The list of evidence holds** says when the recorder's clock or its daylight-saving time could
  not be read, or was put back in that night, so that the footage may be from another hour.
- **Access points:** the page shows a channel value nobody reported as a dash, not as 0 %.
- **A refresh that fails no longer takes away what was already read,** on the tabs of a switch
  and of the hypervisor page. The rows stay, with the reason above them. Choices in the VLAN
  table of a switch that were not saved yet were lost with them.
- **Gateway monitoring: the Telegraf card names the outputs that are on,** also Graphite and
  Prometheus. It showed none for a firewall that writes only to these.
- **Rows and filters that could never show anything are gone:** the filter by zone and the count
  of cameras online on the camera pages, the device ID of a recorder, and the NetFlow port.
- **Docs:** the page about backups has the commands for a restore from database dumps, for Lite,
  Pro and Max.
- **A site's saved VPN configuration can be changed again.** The change ended with a server
  error and nothing was saved.
- **Impossible values are refused with the reason** in VPN connections, site VPN configurations,
  tunnel templates, VLANs and Wi-Fi networks: ports, networks, addresses, blank names, short
  passwords. What is stored already stays editable.
- **A site-to-site tunnel is no longer created with a gateway that cannot receive it,** such as
  OpenWrt.
- **VLANs and Wi-Fi networks:** the API says for each one when the controller has not taken a
  change (`controller_synced`, `controller_warning`). Distributing a VLAN twice no longer adds a
  second record.
- **An operation that your controller does not have is reported as not supported,** not as a
  controller that failed.
- The network statistics count firewalls too, and a NetBird ping no longer reports a peer as
  reached while NetBird is not connected.
- The setup wizard refuses a first username with `<` or `>`, as every other place does, and a
  webhook refuses an edit that sends null as its address.
- **UniFi:** a VPN change refuses the id of an ordinary network. It renamed or deleted that
  network.
- The list of VLAN distributions says which of them were rolled back already, so that a rollback
  is not offered twice for one that left something in place.
- Backup destinations over FTPS: the data connection continues the TLS session of the login, which
  vsftpd, ProFTPD and FileZilla Server ask for unless they are told not to. A server that asks for
  it refused the test of the destination and every backup to it.
- **A VLAN distributed to a UniFi or Omada controller is known at once.** The alignment check
  went on calling it missing until the next sync of the controller, and a second distribution
  was refused there as a duplicate.
- **A change that a controller did not take says why.** When the UniFi console had held back a
  login, and in a change for several controllers at once, the page showed only the name of an
  internal error.
- **An edit that sends null for a value that is always there** is refused with a clear message.
  On about 20 routes it was an error 500, or it was stored and the entry could not be read any
  more.
- **Sign-in with SSO or LDAP** reports the real length of the session. Switching off a second
  factor that is already off no longer signs the account out everywhere.
- **Usernames with `<` or `>`, and languages that FreeSDN does not have,** are refused. An
  account that has one already keeps it.
- **Zero-touch provisioning, RADIUS and traffic rules** refuse entries that could never work,
  such as an unknown device type, a broadcast address or a rule that matches nothing.
- **RADIUS:** deleting a profile that a controller still uses asks first, and a failed 802.1X
  push says why.
- **AI assistant:** the API gives the number of messages of each conversation, and splits the
  tokens of the usage log into question and answer.
- Backup schedules for chosen devices can be saved again. A backup says when a chosen device is
  missing or its location is switched off, and refuses a storage type that is not that of the
  location. Restoring a part the backup does not have is refused.
- Firmware jobs show their reason instead of an error. The catalogue refuses duplicates, bad
  checksums and addresses that are not web addresses, and shows file names without the server's
  path.
- The credential test in Discovery reports success only when the device refuses the same request
  without the login. An open page or a redirect now says that the credentials could not be
  checked.
- Discovery adopts only real addresses, refuses unknown scan methods and ports, and the API says
  when a scan ended.
- Edge agents can use their REST calls again: heartbeat, sign-in check, task reports and subnet
  reports were refused by the CSRF check. Secret values in the settings of an agent are hidden,
  and kept when a change sends the hidden value back.
- Webhooks refuse event names that FreeSDN never sends. A webhook for one of the VPN events the
  n8n node offers now gets it, under the name FreeSDN publishes.
- Installing the sample data twice, or for an unknown site, is refused with a clear message.
- **Omada:** a client of a device that a zero-touch rule moved to another site can be blocked
  and unblocked again.
- **VLAN distribution:** a rollback on a MikroTik no longer removes a DHCP server or an address
  pool that somebody made. While such a server runs on a VLAN interface that the rollback would
  delete, on MikroTik or OpenWrt, the rollback is refused before it changes anything and names
  the server. On MikroTik and OPNsense it leaves a DHCP scope whose range was changed on the device,
  and says what it hands out now. **Drift:** a VLAN that was distributed with the usual DHCP
  range of an OpenWrt router is compared as well. A DHCP server for static hosts only is
  reported once as that, not as missing or as one that could not be read.
- **Omada:** the ports and the PoE of a switch that a zero-touch rule keeps in its site can be
  switched. FreeSDN refused it for good when the controller has the switch in another site.
- **OPNsense:** FreeSDN asks before a change that would also start the changed ports or the new
  name of an alias somebody saved and did not apply. **OPNsense:** a change another administrator
  saves in the same moment as FreeSDN is no longer taken for FreeSDN's own. **VLAN
  distribution:** rolling back an earlier run leaves the DHCP server, alias or VLAN that a later
  one made again, and says that the later one has to be rolled back for that. **OpenWrt:** a
  rollback no longer deletes a DHCP range that was changed by hand when the VLAN had no range of
  its own, nor a DHCP section somebody made. **Drift:** every DHCP range beside the VLAN's own is
  reported.
- **Proxmox:** when Proxmox does not delete a guest because it is in high availability, has a
  replication job, is protected, running or locked, FreeSDN gives that reason. It called the
  outcome unknown, and the guest took no other change until somebody had cleared it.
- **Proxmox:** when one read of a running task gets no answer, FreeSDN asks again after a
  minute, not after five. Until then its guest took no other change.
- **A second run of the installer with nothing new no longer restarts FreeSDN.** Several
  services share one image, and each build of it was marked with the name of its service. So
  every run of `install.sh` made the API, the workers and the database anew. Each image is now
  built once. The first run with this version still does it.
- **Max: the API starts with the log database it needs.** `docker compose up -d --wait api`, as
  after a restore of the database, left the pooler of the log database stopped. The API could
  not reach it, and the command failed.
- **A site whose mapping was taken away from an Omada controller is no longer written to by
  those of the site it was mapped to.** Until the next sync, whoever may use that site could
  still restart its devices and change its VLANs and Wi-Fi networks. FreeSDN now sends nothing,
  and says what to do.
- **Two names given to a VLAN at the same moment: the controller gets the one that was saved
  last.** The first one could arrive last, and FreeSDN showed the other one as sent.
- **Rolling back a VLAN distribution says when the VLAN is there again.** If the VLAN was removed
  by hand and made anew by a later distribution, the rollback leaves that one, on MikroTik and
  OPNsense, and now says so, and that the later one has to be rolled back for it. "Re-apply
  canonical" for a VLAN that was changed on the device now says why FreeSDN cannot do it.
- **Omada alerts are not announced twice when the controller answers only part of its log.** A
  page with fewer alerts than asked for was taken as the whole log, so an alert it left out was
  announced again, and could run its automation again, once it was back on the page. FreeSDN now
  compares the page with the controller's own count.
- **Site administrators can create and delete ring groups in their own sites**, with the same
  right as extensions (`voip.manage_phones`), where their access to the site is write or admin.
  Until now only organization administrators could.
- **A failed Omada change says why.** A port forwarding rule without its WAN port, a URL
  filter rule without its source or a value that the controller did not keep was refused with a
  clear reason that nobody saw: the page and Pending Changes said "OmadaApiError". They now show
  FreeSDN's own reason, or the controller's error code when the controller said no. Its free
  text is still left out, because it can repeat a password.
- **Omada: PPSK and LDAP profiles can be changed.** Every change of an LDAP profile failed as
  "not on the controller", and a change of a PPSK profile as a function the controller does not
  offer. A changed PPSK profile keeps the keys that the change does not name, and one profile can
  be read by itself, with its keys hidden.
- **Omada: a channel value the controller did not report is unknown now**, not 0 %.
- **Omada: locating devices, copying a site and the list of site templates work now.** Moving
  devices to another site uses the controller's own command, with a result for each device; it
  was not tried with a real device yet. What an Omada controller has no command for (resetting a
  device it keeps, making or applying a template, switching a Wi-Fi network for a whole site) is
  refused with the reason.
- **Omada: the stored configuration of a gateway now has its WAN, failover, load balancing and
  dynamic DNS settings**, without any login.
- **Omada: FreeSDN refuses to delete, rename, limit or give a new password to the administrator
  it signs in with.** Do that on the controller, or give FreeSDN another one first.
- **Omada: a change to a device whose site was mapped to another FreeSDN site waits for the next
  sync.**
- **Omada: the eleventh and later administrators can be changed.**
- **Site-to-site VPN: when both sides fail, the message says what each side has.**
- **Plugins: after an update, the restart note covers everything the plugin's routes run**, not
  only the function that lists them.
- **MikroTik: a refused firewall change says why in plain words.**
- **OPNsense: a dedicated user with narrow privileges now sees the ARP and NDP tables, routes,
  traffic, disk and temperature.** OPNsense compares the address with its privileges letter by
  letter, and FreeSDN used a spelling that no privilege but "All pages" covers.
- **OPNsense: when the user of the API key lacks a privilege, the message says for what and
  where to set it**, instead of "Forbidden".
- **PoE page: a site administrator can switch PoE of the switches of their own site**, one port,
  several ports or a power cycle, as on the switch page. Schedules stay with administrators of
  the organization.
- **UniFi: when the console refuses a staged change, FreeSDN says why.** The answer named only an
  internal error; it now carries the console's own error code, such as `api.err.VlanUsed`, or
  says that this version of UniFi Network does not offer the function.
- **UniFi: a staged new Wi-Fi network is accepted by UniFi Network 11.** This version wants a
  group of access points with it. Without one in the request, FreeSDN names the console's own
  group of all access points.
- **UniFi: a function that the console does not offer is no longer reported as "may already have
  taken effect".** Nothing was changed there, and the staged change is closed as refused.
- **Wi-Fi: switching off a network that FreeSDN does not know on its controller** no longer says
  that it is synchronized. Nothing was sent, and the network could still be on the air when the
  controller's answer to its creation had been lost. The entry can be deleted now, and the
  answer says that only FreeSDN's record went.
- **VLANs and Wi-Fi: a change that a type of controller does not take from here** is explained
  in plain words.
- **MikroTik: a rule edit** is no longer refused because the router changed what it says about
  the rule ("invalid") by itself.
- **Gateways: a new one that nobody has reached yet** is no longer counted as offline. The API
  counts it as `never_asked`, and the log of a sync names what was read and could not be stored
  (`not_stored`).
- **UniFi: a change of a radio** that the access point does not have, or one that sets nothing,
  is refused. It was reported as done.
- **Setup: the check of the database** tells how many migrations are pending. It failed when
  there was one.
- **Automation: "Send webhook" uses the address in the rule.** The message went to the webhook
  of the organization instead, and the run said it was sent. The headers and the signature of
  that webhook do not go along to another address. A rule that has an address sends there from
  now on.
- **Automation and notifications:** a rule named with spaces only, and headers of a webhook that
  are no names with values, are refused when they are saved. Headers that were not valid JSON
  looked saved, and the last valid ones were sent.
- **A database that was once restored from a dump can be upgraded.** Every 27.01 beta refused
  it: the upgrade stopped with "Release operation schema differs from frozen definition", and
  the server did not start. No data was lost, and this version upgrades such an install. The
  same check stood in the way of delivering or deleting edge agent releases after the dump of
  a beta was restored.
- **A new install no longer logs that its release signing identity needs a recovery.** It has
  none until a release is signed.
- **OpenWrt: deleting an entry that was changed on the router** since the list was loaded no
  longer reports success while the entry stays active. FreeSDN says so and asks to load the list
  again. After each delete it looks whether the entry is gone.
- **OpenWrt: DHCP reservations and WireGuard peers that the router cannot use** are refused with
  the reason: the same address or MAC twice, a MAC or name that is not valid, an address outside
  its networks, the same peer key twice. Such an entry could stop DNS and DHCP on the router.
- **OpenWrt: the API answers with more of what the router has:** the firewall log, stopped
  services, connections and all packages. The WireGuard handshakes too, once the login may run
  `wg show`; the page about OpenWrt in the docs has the lines for its rights.
- **OpenWrt: undoing a distribution** leaves a DHCP range that somebody changed by hand since,
  and names both.
- **OpenWrt: a staged firewall change whose rule is gone on the router** says so in plain words,
  and what to do.
- **Gateways:** the tools work for a gateway without a site.
- **pfSense: a static route that is switched off** no longer goes on carrying traffic. pfSense
  takes a route out of its routing table only when it is deleted, so FreeSDN makes it anew as a
  route that is off, and says "off" once pfSense has applied it.
- **pfSense: a staged edit or delete** is refused when the object changed on the firewall since
  it was staged. The answer names the fields that changed. Staging one now needs the firewall to
  answer.
- **pfSense: a second identical port forward, static route or domain override** is refused. Of
  two that are already there and the same in every field, one can be deleted again. Forwards
  that differ only in their source or destination can be told apart.
- **pfSense: a staged change that the firewall refuses** shows the firewall's own reason.
- **pfSense: rules for which the firewall keeps no save time** can be edited on the gateway page
  again.
- **Gateways: a DHCP range that was changed on the device** is reported as drift. A range edited
  in FreeSDN now reaches the DHCP scope that FreeSDN made on pfSense or OpenWrt, on OpenWrt also
  when the subnet was edited with it, or when an older version had set it one address too long.
- **Role map: a gateway of another site** is refused when the map is checked and when it is
  saved, and the site is named.
- **Gateways:** the VPN tab and the API name the kinds of VPN tunnels that could not be read
  (`unread`). They looked like kinds without tunnels.
- **Gateways: pressing Sync no longer delays the next full sync.** It reads only name, model and
  version, and yet the full one waited a whole interval after it.
- **A scan that ran for its full 30 minutes** is no longer marked as timed out while its result
  is on the way, and a late result clears that error.
- **pfSense:** aliases, port forwards, rules, DNS, DHCP mappings, routes and services changed on
  the gateway's page answered with a server error although the change was made. A second try
  could make the same object twice.
- **Plugins:** failures and requests that hang count in a router inside the plugin's router
  too. A plugin that keeps failing there is paused like any other.
- **Anomaly rules raise far fewer alerts for healthy devices.** Two readings in a row that are
  just past the deviation you set wait for a third. A clear jump is still reported at the
  second.
- **Cameras behind recorders of other brands that speak Hikvision's API** show their timeline
  and recorded video. Over ONVIF they had none.
- **Restoring phones names the ones to check** when their server may belong to a phone system
  that was added since the backup.
- **Quick changes to the scan schedules of an agent** can no longer leave it with the older
  ones.
- **Syslog and flow records:** a retention that is raised during the nightly clean-up keeps its
  rows from then on.
- **VPN:** the API says that the check interval and the latency limit of a site have no effect.
  A site's VPN is checked only when you test it.
- **Marketplace: a plugin that is installed as a pre-release can be updated to the finished
  version.** 1.2.0-beta.2 counted as newer than 1.2.0.
- **Marketplace:** the pages and the API tell whether a plugin comes from the signed catalogue
  (`signed_catalog`).
- **MikroTik:** the question before a rule, an address list entry, a route or a VLAN entry of a
  bridge is deleted says when that could cut FreeSDN off from the router.
- **Omada:** a change of a VLAN, or blocking a client, is held back when its Omada site belongs
  to another site in FreeSDN since the last sync. It went to the wrong site.
- **FreePBX:** a new voicemail PIN is not sent while the phone system's AMI does not answer. The
  other settings of that mailbox could be lost.
- **Site-to-site VPN:** a push that could lose a preshared key set by hand on a pfSense asks
  first, also when only undoing the push would lose it.
- **Omada: adopting, forgetting, restarting, blocking, unblocking and disconnecting several
  devices at once works,** and the change says what became of each one. The controller has no
  such call for most of them, so nothing happened. A device of another site is refused before
  anything is sent.
- **Omada: the live routing table** loads again, on controller 5.15 and 6.3.
- **Omada: the PoE schedules of the controller** can be made, changed and deleted again through
  the API (`/switches/{id}/poe-schedules`).
- **Omada: the location of an access point** keeps the address that is stored with it on the
  controller.
- **UniFi:** upload and download of the clients were swapped.
- **VLANs: a changed description no longer takes back a name** that was given on the controller
  since. Only a changed name is sent.
- **Logs and traps that an agent forwards** are linked only to a device of the agent's own site.
  With the same address at two sites, the entry could name the wrong device.
- **Log, trap and flow receivers** stop when they are switched off, also after one of them could
  not start.
- **A device with two entries,** for example after it was replaced, can be restarted. The
  restart is recorded on the entry that its controller still lists.
- **Proxmox: a changed tag** that differs only in upper and lower case is no longer reported as
  done when the cluster did not take it.
- **Sign-ins that were ended before 26.09.0** stay refused, also when the session lifetime was
  made shorter since.
- **OPNsense: FreeSDN asks before it loads what somebody else saved.** A load of the rules also
  starts rules and aliases that a person saved in OPNsense and never applied. FreeSDN names them,
  with who saved them and when; where nobody can be asked, as in a port forward or a
  distribution, it refuses. Give its API key "Diagnostics: Logs: System". Without it FreeSDN
  cannot tell: it asks where it can, and a port forward or a distribution goes out without the
  question. The connection test names a right that is missing.
- **OPNsense: an alias that FreeSDN could not check** is no longer taken for applied. That was
  so for every alias behind the twentieth.
- **OPNsense: a firewall that was removed and added again** under another address keeps what
  FreeSDN knew about a change that had cut it off.
- **OPNsense: going back after a change of the traffic shaper** no longer brings back a firewall
  rule that was removed since, and going back after a rule change keeps the settings of the
  shaper.
- **OPNsense: changes of OpenVPN** wait for staged rules only where they reload the firewall.
- **Alerts:** a notification says so when resolving an alert did not settle what it is about.
- **Analytics:** a chart over a long time range no longer fills the memory of the database, and
  one that takes too long is ended with a message instead of going on in the background.
- **Plugins:** with more than one organization, an AI tool of a plugin asks for the permission that
  the caller's own organization needs for it.
- **Cameras:** a change that a Hikvision camera refuses is recorded as refused, not as one whose
  outcome is unknown. A search for recordings ends after two minutes.
- **Cameras:** a camera on an ONVIF recorder is shown as "Not reported" instead of "Online", because
  such a recorder never says whether a camera is online. It stays on the camera wall.
- **Full backups:** an expired one goes only when a newer one was read to its end and is sound.
  FreeSDN takes up to ten minutes for each file; where that is too short, the old one stays and
  its row says so. One made before 27.01 can lack a module, so it no longer replaces another.
- **Agent scans:** a scan started on the agent's page may take up to 30 minutes. Ten were too
  short for a full scan of a network with more than about 700 addresses.
- **Two people who change the same WiFi network at the same moment:** FreeSDN shows what the
  controller took last. It could show the other VLAN until the next sync.
- **A PoE schedule leaves a port alone that somebody switched after its time,** also when that
  change was staged before it, or when the switch did not confirm it. Its next try switched the
  port off again.
- **Gateways:** the note that a section was read and not stored stays until a sync has stored
  it, also after a manual sync or a failed connection in between.
- **Import wizard:** an import that stops half way ends with a report of what was imported
  and what was not, instead of going back to the choices without a word.
- **Phones:** a phone, a template or a scan without a site goes to a site the person may
  change, not to the oldest one they may see.
- **Cameras:** acknowledging several events tells how many were left out.
- **Analytics:** the site comparison counts devices whose state is unknown.

## [27.01.0-beta.8] - 2026-12-26 - Drift found on every gateway, and refusals that say why

The eighth public beta of FreeSDN 27.01. Drift checks look at every gateway of a site, a
refused change names its reason, and what is not known is shown as unknown. It is a beta:
**back up your data before upgrading**, and report what you find.

### Upgrade notes

- **One database migration since 27.01.0-beta.7,** and no new settings. It runs with the
  update. It adds an index to the call records, which takes longer the more of them there
  are. Coming from an older version, the upgrade notes of the betas below apply as well.
- **An alert rule whose comparison cannot be read is shown as paused.** The API took a
  threshold rule with `=` or with a text as its limit; it looked active and never fired.
  Such a rule is refused at the save now, and one stored before says what to correct.
- **An API key no longer sets up a sign-in provider,** changes how one signs accounts in,
  switches a disabled account on, or restores a backup that brings accounts back. Do these
  signed in. A key may still rename a provider and preview a restore.
- **Restarting a firewall takes an administrator** in a bulk job and from the device list
  too, as on its own page. Operators still restart switches and access points.
- **A new address or port of a camera needs its password again,** as one of a recorder
  does. The web port does not.
- **LDAP accounts are bound to the id the directory gives a person,** no longer to the
  person's place in it. That happens at the next sign-in, with nothing to do. A directory
  that is set up again from nothing gives new ids: its people then need new accounts.
- **The server needs more memory than its limit gave it.** Pro now allows 1.5 GB (it was
  1 GB) and Max 3 GB (it was 2 GB). An update keeps your env file: set `API_MEM_LIMIT=1536M`
  (Pro) or `API_MEM_LIMIT=3G` (Max) there. At the old limit, a server process could be ended
  in the middle of a request. The server's log warns at the start when the limit is too low.
- **Reading the list of backups, schedules and storage locations needs the right to see
  backups.** Guests and API keys without it no longer can.
- **Webhooks, connections, automation rules and plugins no longer hear `notification.*`.**
  These events are the bell messages of one person each. Name the event itself instead, such
  as `alert.fired`.
- **A MikroTik change that sets a script** (`on-up`, `on-login`, `lease-script` and the like)
  is refused. Set scripts on the router itself; clearing one works as before.
- **Making a TrueNAS pool asks for the same confirmation as a deletion,** because it erases
  the disks. A script that applies such a change has to send `confirmed: true`.
- **The API refuses what it used to take and ignore:** `null` for a controller field that must
  have a value, a login inside a controller's `config`, a metric threshold that is no
  comparison with a number, a metric reading in the future, and suppressing a metric alert.
- **The page Advanced Switching for Omada and the port mirroring card are gone.** No
  controller we tested (5.15, 6.2 and 6.3) offers sFlow, mirror sessions, LLDP-MED, QinQ,
  MSTP, a PoE budget, a voice VLAN per switch or jumbo frames per port to FreeSDN, so the
  page could only show errors. Set these on the controller. A change of one of them that
  still waits is listed under Pending Changes and can only be discarded.

### Security updates

- **Live view:** the browser's connection carries the request for the picture only. Whoever
  could watch a camera could also send sound to it through that connection, without the
  right to talk and in read-only mode.
- **API keys, firewall restarts, camera addresses:** see above.
- **Cameras:** a camera record with a wrong password no longer gets the connection that
  another one with the right password had opened a moment before.
- **PoE schedules:** the members of a device group with a PoE schedule are changed by
  administrators of the organization only, because the schedule switches their ports.
- **Modules that are switched off:** a change that was waiting is no longer sent to the
  device, and the UniFi firewall routes close with the firewall module like the others.
- **Plugins:** a secret setting that is not text is refused. It was stored unencrypted. A
  package that brings Python packages of its own past the check of its dependencies is
  refused, and a signed public request cannot be sent a second time.
- **Backups:** who makes, downloads, restores or deletes a backup, or changes a schedule or a
  storage location, is in the audit log, and without that entry nothing is done.
- **Hidden secrets:** zero-touch profiles and the tasks of an agent no longer show passwords
  and Wi-Fi keys. The profiles need the right to read configurations. The list of changes no
  longer shows the private key of an Omada certificate, the SNMP community of a device, or
  what a change writes into a Proxmox guest (a file, or the input of a command).
- **Bell messages:** a webhook without a list of events got the messages of every user.
- **MikroTik scripts:** whoever could change a network setting could leave a script that the
  router runs by itself (see above).
- **Omada:** a reboot schedule needs a site administrator, as a reboot does.
- **Edge agent releases:** an agent of a deleted or switched-off organization no longer gets
  them.
- **VPN templates** of the whole organization cannot be changed with read-only site access.
- **MikroTik:** a file that the router would install or run by itself cannot be fetched.
- **LDAP:** whoever gets the directory name of a person who left no longer gets the account.
- **Imports:** a controller at an address that its page refuses is refused in a file too.
- **Controllers:** a login sent inside `config` was stored unencrypted, and somebody with one
  site saw which other sites a controller serves. The settings of an Omada guest portal
  showed its passwords to every reader.

### Changed

- **The README grades each vendor as the application does:** what FreeSDN reads and what it
  changes, apart, by what was tried on real devices.
- **SLA policies, correlation rules and scan schedules** say when the person who saved them
  last can no longer change them. They go on as before; saved again by somebody who may, they
  say nothing any more. Alert rules are still paused in that case.
- **Sign-in providers:** the settings page has fields for the role a group gives, the names of
  the account details, a group filter, further addresses, and trust in the provider's own
  second factor.

### Fixed

- **Alerts, further devices:** somebody who already heard of a device is told only of the
  next ones, and "Now also" waits for whoever the alert itself could not be sent to.
- **SLA breaches** are told only once they are saved. A check that failed half way told
  everybody and kept no record, and the next one told them again.
- **Discovery:** a page or device that says "unified" is no longer taken for one of
  Ubiquiti's. FreeSDN's own page was.
- **OpenWrt:** of two DHCP sections for one interface, only FreeSDN's own is removed, and the
  step says when the other still hands out addresses. Before, the first one went, whoever
  had made it.
- **OpenWrt, WireGuard:** a change of a peer no longer cuts the router off when FreeSDN
  reaches it through that tunnel, and a tunnel that stayed down is reported as down.
- **OpenWrt:** the services FreeSDN needs cannot be stopped from the page, and stopping the
  firewall or SSH asks first. The outside port of a port forward can be changed alone, and
  a DHCP range that starts at the first address ends where it should.
- **MikroTik:** distributing a VLAN that is on the router already checks its address. A
  missing one is added, a different one is refused.
- **Address sets in use:** an OpenWrt address set, or a MikroTik address list that a
  distribution made, is not removed while a firewall rule uses it. The rules are named.
- **pfSense:** renaming a VLAN no longer applies interface changes somebody else left
  waiting.
- **Gateways:** one without a site keeps its imported rules, tunnels, leases and interfaces,
  and a section that could not be stored is named in the sync status. Very large rule
  counters no longer stop the import.
- **Drift checks** compare the VLANs imported from a gateway, name those that are only
  monitored, find DNS records with a short name, and close an event once the drift is gone.
- **The import wizard** waits for its turn at a gateway and leaves paused ones alone. A
  cancelled import can no longer be applied, nor a completed one cancelled.
- **Import from the brain:** the API's answer names the VLANs of the site that the brain
  does not have.
- **Drift checks look at every gateway of a site.** They read the brain alone, so a VLAN
  removed by hand on another gateway was never reported. A VLAN that is switched off on a
  MikroTik router is reported too.
- **A VLAN interface removed by hand on a MikroTik router can be put back whole.** RouterOS
  keeps its address and DHCP server without an interface. "Reapply" failed on the DHCP
  server, and the next check then reported no drift.
- **UniFi: fewer logins.** The network, switch, access point, PoE and device pages share one
  login per console, so several changes in a row no longer run into its login limit. A
  login limit is no longer taken for a wrong password: FreeSDN waits a minute (up to 15 if
  it keeps happening) instead of 15 minutes and more, and says why.
- **UniFi: devices restart and blink from their own page,** in a batch and from an
  automation. The request was always refused.
- **Omada: a refused change names its reason,** such as switching a Wi-Fi network off for a
  whole site, instead of an error code.
- **A new Wi-Fi network names the settings that were not sent to the controller:** client
  isolation, band steering, fast roaming and the rate limit. It was shown as synced.
- **Clients:** blocking or unblocking a client whose device has no controller is refused.
  It was shown as done, and nothing was sent.
- **Unknown readings of switches and clients are shown as unknown,** no longer as 0.
- **A function that a controller or its firmware does not have is reported as not
  supported,** no longer as a controller error or an empty list.
- **Ports:** QSFP ports are recognised, and 10G copper ports are no longer shown as SFP+.
- **VPN page:** it tells when this node waits for approval, is starting or is offline, and
  which mesh it is disconnected from.
- **Phones:** restarting several phones in read-only mode is refused at once.
- **Cameras:** streams use the known RTSP port instead of always 554, and an address that
  is too long is refused with a clear message.
- **Setup wizard:** it counts devices, and no longer logs failed sample data as installed.
- Plugin reviews come with their total, every paused alert rule with a reason code, and
  the devices of the topology map with their manufacturer and controller.
- **Role maps:** a wrong device is answered with the reason instead of a server error, as is
  a DHCP scope for a VLAN that does not exist.
- **Sign-in with an identity provider:** an issuer typed with or without a slash at its end
  works. When the provider cannot be reached, or FreeSDN was opened under another address
  than its public one, the page says so.
- **Sign-in with LDAP:** somebody renamed or moved in the directory keeps the account. The
  connection test finds a wrong base DN and a filter with a mistake in it, two people for
  one name are refused, and the filter for groups is used.
- **Alert rules on processor, memory and temperature** fire and end as they should. These
  values come once per sync, and the rules looked back ten minutes only: some checks found
  nothing, and "for 30 minutes" was hardly ever reached.
- **Alerts:** a slow mail server no longer keeps alerts from ending by themselves. Deleting a
  rule closes its open alerts, and deleting a camera, a recorder or a site closes the SLA
  breaches about it.
- **Alerts of one outage:** once somebody has acknowledged an alert, the outage raises no new
  one each hour, and its end is told once. An alert resolved by hand comes back only with a
  new reading. The alerts of a device or site that was deleted end, and so do those a reading
  raised of a device that moved to another site.
- **Alert rules on a device group** also read its devices at other sites, and a rule whose
  sites, devices or groups are all deleted is shown as paused. An anomaly alert no longer
  waits for what another device does every night.
- **Rebooting a recorder** no longer answers that it failed after the recorder accepted it.
- **Camera events** carry the real time when a recorder's clock is wrong, so Play opens the
  right footage. Events stored before keep their time. A busy recorder's alerts are no longer
  dropped after the first 20 of a read.
- **Recorders:** one that has not answered for 30 minutes is shown offline with its cameras,
  and the offline events are sent once. Discover and import say when it did not give its list
  of channels, and a sync no longer changes cameras from an incomplete one. The clock check
  no longer counts waiting time as a difference, and names recorders it could not read.
- **Camera push messages** go only to public https addresses, and no longer to accounts that
  are disabled or deleted.
- **Cameras:** one without a recorder takes its stream and snapshot addresses along when its
  address or a port changes. PTZ tours and network settings that could not be read are shown
  as an error, not as none, and an ONVIF snapshot comes from the port the camera names.
- **Licence plates:** Plate Recognizer and OpenALPR are asked in their own formats. Neither
  could ever read a plate. Only a plate read with enough confidence is stored.
- **Devices with a warning** have readings again (their state, processor and memory), so the
  alert that one was offline ends once it answers.
- **Dashboard:** the alerts of alert rules are counted and listed under recent activity. Only
  those of metric thresholds were.
- **Metrics:** the number of clients of a device no longer drops to 0 between two syncs of a
  controller that syncs less often than every 15 minutes. The totals of a chart are those of
  its readings, "last" gives one value for each step, and the clients of a site are told
  apart as wired and wireless.
- **Clean-up of metrics:** with metrics kept longer than a week and many devices, the nightly
  clean-up failed, and all readings stayed for 90 days.
- **Phone systems:** Sync now and the discovery no longer sign in to a PBX without its login
  and then mark it as failed.
- **Sites with more than a network controller:** VLANs and Wi-Fi can be created and changed
  beside a hypervisor, a storage box or a PBX, and Wi-Fi beside a firewall. Each counted as
  a second controller, so FreeSDN said that it could not tell which one was meant. Such a
  site can be aligned in the VLAN overview too, and a PBX no longer counts as a controller
  on the pages or in the quota.
- **Discovery** of a controller that is disabled, a PBX or already syncing says so. It
  answered "started", and nothing happened.
- **Site comparison and analytics:** a device whose state is not known no longer counts as
  offline in the online share, and firmware figures that cannot be read are an error, no
  longer empty.
- **Omada:** firmware, log and PoE schedule pages say when the controller refuses or does not
  answer. They showed an empty list. The firmware overview and the state of the controller
  do too, and zero-touch no longer says that the controller offers no version.
- **Proxmox and TrueNAS:** the text "false" for a yes-or-no value counted as yes.
- **Proxmox:** a guest can be taken out of HA on Proxmox VE 7 and 8 too. One guest with a
  full disk no longer blocks the restart of nodes and changes of HA. A sign-in that asks for
  a second factor says so, and so does a SPICE console, which FreeSDN cannot open. A change
  that names two guests is refused. A storage that only some nodes have no longer shows an
  error, rules in lists of more than 900 can be changed, and an upload that broke off no
  longer leaves its file behind.
- **Proxmox:** a host that no longer answers is shown as offline at the next sync, also with
  an API token. It stayed "connected" for up to an hour. Opening the SDN tab holds nobody up,
  a guest with a fraction of a CPU no longer breaks the sync, and the SDN lists say when
  Proxmox did not answer or gave more than FreeSDN shows.
- **Backups:** the webhook addresses of automation rules work after a restore on another
  system, and a backup that a restore is reading cannot be deleted.
- **Network distribution:** one that waited is checked again before it sends anything: the
  VLAN, the roles of the site, and the rights of whoever started it.
- **Phones:** a restart is sent once, also when a worker stops in between. A restart or a
  reset that the phone did not answer is shown as not known, no longer as done.
- **Phones:** one that refuses its saved login is left alone for an hour, or until a login is
  saved. FreeSDN's checks used to lock the phone's admin account. A factory reset removes the
  saved login too, and one saved password that cannot be read no longer stops the check of
  all other phones.
- **Phone discovery:** a scan that runs out of time keeps what it found and says so. An odd
  device, or two with one MAC address, no longer ends it. Phones without a web page are found
  too, and none is shown as registered only because it answers.
- **Call records:** calls are no longer imported twice, a long import goes on where it
  stopped, and days follow the time zone of the site.
- **FreePBX:** every request closes its connection to the PBX. They used to stay open. An API
  that is down is no longer reported as a wrong password, the dashboard counts calls and not
  channels, and the login in a trunk's registration text is hidden everywhere.
- **Updates of the edge agent:** a download no longer breaks off when something else is
  written at that moment, nor after two minutes on a slow line; uploads neither. Uploaded
  versions still work after their volume was moved or restored.
- **MikroTik IPsec:** an edit of the tunnel through which FreeSDN reaches the router asks
  first. Revoking a certificate does too.
- **OPNsense:** after an OpenVPN or IPsec change FreeSDN looks whether it still gets in, as
  after one to WireGuard, and raises an alert when it does not.
- **OPNsense:** a change that the firewall does not confirm is shown as unclear, no longer as
  done. With Kea and Dnsmasq both on, a DHCP range is removed from both.
- **Stopping FreeSDN:** camera streams and controller sessions are closed all at once, so the
  stop is no longer cut off while plugins and automations still end.
- **Omada:** a change that waited while its site was linked to another Omada site is refused.
  It went to the old one.
- **VPN:** a disconnect stands, also when FreeSDN was just connecting again. The warning that
  a certificate expires ends when the site no longer uses it.
- **VPN route conflicts:** two sites that name each other's networks, and two ways to one
  site, are no conflict. A report that could not be made no longer says that all is well.
- **Site-to-site tunnels:** a WireGuard tunnel whose peer is gone from the gateway is shown
  as down, and a slow gateway no longer makes the tunnels of the others look down.
- **Pages of one vendor** opened for a controller of another say so.
- **Zero-touch rules** for one controller or one site can be made again.
- **Connections:** one on "a change was staged" that stages a change itself no longer starts
  on its own change, again and again.
- **Collector:** one malformed NetFlow packet can no longer hold it up for seconds. A
  receiver whose port cannot be opened no longer restarts the others every 30 seconds, two
  receivers cannot have the same port, and a stop first stores the flows it holds.
- **Assistant:** a model that writes broken tool arguments is told so, and the question goes
  on. Long answers no longer end after 60 seconds behind the optional web server.
- **People limited to sites** no longer see alerts without a site on the dashboard and in the
  assistant, as on the Alerts page.
- **Dashboard:** a figure that could not be read is an error, no longer 0.
- **Syncs:** when only the devices of a controller could be read, the controller says so.

## [27.01.0-beta.7] - 2026-12-26 - Clearer rights, and OPNsense changes that load for sure

The seventh public beta of FreeSDN 27.01. Rights are clearer, OPNsense aliases and rules are
looked after until they are loaded, and many figures now say what the lists say. It is a
beta: **back up your data before upgrading**, and report what you find.

### Upgrade notes

- **No database migrations since 27.01.0-beta.1,** and no new settings. Coming from an older
  version, the upgrade notes of the betas below apply as well.
- **Security events are for administrators of the organization.** That is the list, the
  summary, the anomalies and the live events. Site administrators, operators and viewers no
  longer read them.
- **Operators no longer cut the power of a PoE port through the API.** The port routes under
  `/network/devices/{id}/ports/` that switch PoE or change a port ask for `network:write`
  now, as the switch pages already did.
- **API keys:** evidence holds need `cameras.playback` or `cameras.export`. Every role a user
  can have holds one of them, a key with `cameras.view` alone does not. A key with
  `audit:read` reads security events only when its owner is an administrator of the
  organization.
- **OpenWrt at a port that ends in 443 is asked over HTTPS now,** also when its certificate
  is not to be checked. Before, only port 443 itself was, so a LuCI on 8443 got the login
  unencrypted, or gave no answer. Ports 80, 8080 and the like stay as they were. A router
  that speaks plain HTTP on such a port needs another port.
- **Most Prometheus series of the API carry a label `worker`.** On Pro and Max a scrape
  reached one of several API processes and showed its counters alone; now one scrape shows
  all of them. Your own queries should add the workers up: the sum after `rate`, the highest
  value of a gauge. The figures of the job queues and the build info have no such label. The
  alerts that FreeSDN ships need no change.

### Security updates

- **Single sign-on:** a person whose account was deleted no longer gets a new, active one by
  signing in again. The new account waits until an administrator activates it, and the
  administrators are told.
- **OpenWrt:** the login is no longer sent in clear to a port that ends in 443 (see above).
- **Live updates:** a filter that names only sites the client may not see meant every site
  it may see. It now means none.
- **go2rtc:** no public STUN servers are built in any more.
- **Deleted devices and users:** the ports of a deleted device could still be listed and
  changed, and a deleted user was counted under its role.

### Changed

- **Alerts:** when further devices join an anomaly alert that is still open, one more
  notification names all of them. Before, only the first devices were told.
- **A confirmation question names the parameter that answers it** (`confirm_with` in a 409
  `confirmation_required`), so a client no longer has to read it from the text. The one of
  an agent task has none: its answer is in the task's own data.
- **The API logs who is slowed down by the request limit,** one line a minute for each
  caller.
- **Auto-adoption:** when a rule would have adopted a device that another controller
  manages, the Lifecycle page says why it did not, and what to do.

### Fixed

- **OPNsense:** a start of the packet filter or of OpenVPN loads every saved rule and alias.
  FreeSDN now asks first when somebody saved an alias and never applied it, and looks
  afterwards whether it still gets in. The audit log also names a load that FreeSDN
  discarded itself.
- **Proxmox (API):** the log of a node gives its newest lines. It gave the oldest ones
  Proxmox keeps. `start` now leaves out that many of the newest lines.
- **OPNsense:** an alias change is loaded for sure. When OPNsense was just refreshing its
  alias tables, it skipped FreeSDN's load and still answered "ok", so rules with that alias
  matched nothing for a while. FreeSDN now looks again until the table is filled, and says
  so when it stays empty.
- **OPNsense:** the connection test says when the API key lacks the right "Diagnostics: PF
  Table IP addresses". Without it FreeSDN does not notice an alias that was saved and never
  applied.
- **Valkey:** when the job queue's log cannot be written to the disk, Valkey now refuses new
  jobs until the disk works again. Before, it went on confirming jobs that a power cut would
  have lost.
- **Network distribution:** a rollback no longer stops half done when somebody had removed
  its alias on an OPNsense where other changes wait to be loaded. It is refused before its
  first step.
- **TrueNAS:** FreeSDN asks only for the pools' own datasets when it reads their space. On
  an appliance with very many datasets the answer could be too large, and the raw size was
  shown.
- **Alerts:** an anomaly rule raises no alert for what a device does at the same time of day
  on three of the last seven days, such as the first clients of the morning after a quiet
  night. A device that goes offline or restarts every night still raises one.
- **Plugins:** the pages offer the update of a plugin that is turned off, which stays off.
  Until now only the API did it, and the pages asked to turn it on first.
- **Audit log:** a log that was stopped by a number in an older entry (`-0.0` or `1e+16`,
  written up to 27.01.0-beta.4) goes on again. An altered entry is still found.
- **Monitoring with the VPN overlay:** Prometheus reaches the API. Its metrics and the
  alerts on them were missing, and "API unreachable" fired for good. The nginx edge works
  with the overlay now too.
- **Evidence packages behind the nginx edge** may take longer than a minute. Caddy, the
  default edge, never had that limit.
- **Recorders:** a sync stores the vendor of a recorder that was saved without one; a
  Hikvision recorder under a longer name keeps its cameras' addresses after one missed
  sign-in; one whose vendor names two makers is polled; evidence is also tried on recorders
  that sell under another name.
- **Cameras:** a camera of another brand without a stored stream address says what to enter,
  instead of reading as offline.
- **Discovery:** one closed site, or one row that somebody is changing, no longer ends the
  discovery of the controller's other devices.
- **Network map:** a switch that speaks LLDP and CDP is one link. Deleted devices are gone
  from the lists, the figures and the topology of the network module.
- **WiFi:** `unknown` cannot be stored as the band of a network.
- **Proxmox:** an NVMe or USB disk is shown as what it is.
- **Security and Logs pages:** an address block that ran out is no longer counted as active.
- **Agent schedules:** the schedule of a deleted agent can be switched off.
- **VPN:** the overview counts the tunnels an account limited to sites can see in the list.
- **VPN:** Tailscale without a login reads "Not signed in" on the overview. It read as
  connected. On a narrow card an address no longer runs into the label next to it.
- **Single sign-on:** when FreeSDN refuses a person, the page shows the reason. It showed an
  error about the session.
- **Assistant:** a change that is refused late no longer ends the chat with an error.
- **Installer:** the command it prints for going without the VPN gives Tailscale's files
  back, so the next start no longer waits six minutes.
- **README:** PTZ and call control are refused in monitor-only mode, as they have been since
  27.01.0-beta.1.
- **Overlay names:** a controller or gateway can be saved under its `.ts.net` name when the
  overlay's own proxy looks names up (`VPN_MODE=userspace`). Any other name without an
  address is still refused.
- **Logs overview:** the counts of errors, warnings and critical events, the trend and the
  charts go by the level the list shows. A day with three failed sign-ins read as 0 errors.

### API

- 409 `confirmation_required` carries `confirm_with` wherever a parameter answers it.
- 409 for the live picture of a camera of another brand that has no stream address.
- 422 for the WiFi band `unknown` on a new network.
- Proxmox `disk_type` can be `nvme`, `usb` or empty.
- `/metrics`: label `worker` on most series.
- 403 for `/security/events`, `/security/summary` and `/security/anomalies` without
  `audit:read`, which only administrators of the organization hold by default, and for
  `/cameras/evidence` without `cameras.playback` or `cameras.export`.

## [27.01.0-beta.6] - 2026-12-25 - The device list works again with an OPNsense in it

The sixth public beta of FreeSDN 27.01 is beta.5 with one repair. **Update if you run
27.01.0-beta.4 or beta.5 and have an OPNsense,** or if your device list does not load. It
is a beta: **back up your data before upgrading**, and report what you find.

### Upgrade notes

- **No database migrations since 27.01.0-beta.1,** and no new settings. Coming from an
  older version, the upgrade notes of the betas below apply as well.
- **Nothing to do after the upgrade.** Your devices were never gone, only the list failed.

### Fixed

- **The device list failed for everybody in the organization** as soon as one device in it
  was an OPNsense that FreeSDN had read as a controller. The server answered with an error
  500, since 27.01.0-beta.4. This happened when an OPNsense was added on the Controllers
  page. It could also happen after an upgrade from 26.12.0 or older, when a change of an
  OPNsense gateway had been staged there. An OPNsense added as a gateway since
  27.01.0-beta.1 was not affected.

## [27.01.0-beta.5] - 2026-12-24 - Clear rights for WiFi, firmware and sites, and evidence that waits its turn

The fifth public beta of FreeSDN 27.01. Three rights are now the same on every page, a
live camera picture ends when the right to it is taken away, evidence exports no longer
hold up alerts and backups, and imports say beforehand what they will not take. It is a
beta: **back up your data before upgrading**, and report what you find.

### Upgrade notes

- **No database migrations since 27.01.0-beta.1.** Coming from an older version, the
  upgrade notes of the betas below apply as well.
- **Operators do not change VLANs and WiFi networks.** Most pages already refused it; the
  routes of the network module still allowed it. They ask for the right `config:write`
  now, which administrators hold. Reading stays as it is.
- **An organization administrator can start firmware upgrades,** and everybody below that
  role cannot. The right is `firmware:upgrade`. A site administrator could still install
  firmware on an OPNsense or a MikroTik; that is refused now.
- **A site administrator can edit the own site, and no longer delete one.** Deleting asks
  for `site:delete`, which organization administrators hold. An API key with scopes can
  now edit and delete a site too, when it has these rights and its owner's role holds
  them.
- **Read-only mode refuses "Provision" for phones.** It refused only the restart after it,
  so a phone that asks for its settings by itself still took the change.
- **Evidence exports take turns.** A worker with several processes keeps one of them free
  for other jobs, so on lite one export runs at a time and the next ones wait as
  "pending". With a single process, the jobs that wait go first.
- **With `ENFORCE_ORG_QUOTAS` on, every way in counts.** A controller sync, the automatic
  adoption after a scan, a first sign-in through SSO or LDAP and a data import could go
  past the limit of an organization. What does not fit is left out, and named. FreeSDN
  ships with this switched off.

### Security updates

- **A right that is taken back ends the open live picture.** The sites and camera grants
  of a viewer were checked only when the picture opened, and it ran on until the browser
  tab was closed. They are now checked every five minutes, and at once after a change.
- **Read access to a site cannot change the VPN of FreeSDN itself.** The VPN pages refused
  it, but the assistant, a connection and an automation could stage the same change.
- **The passwords in the overrides of a device survive an edit.** An override that was
  read, changed and saved stored `***` as the password. A hidden value now keeps what is
  stored, and `***` itself is refused.
- **The audit log keeps camera changes that failed.** When the camera refused a setting or
  did not answer, the record was lost with the request. A movement without an answer is
  recorded as failed, because the camera may have moved.
- **Records of cameras, recorders and evidence name their site,** so they no longer vanish
  from the Logs page as soon as a site is chosen.
- **Dependencies:** axios is updated to 1.22.0 for GHSA-26pv-57r2-4g6r.

### Added

- **The list of agents marks one that needs attention,** because its clock is off or a
  listener does not run. The agent's own page names the trouble.
- **A deep probe shows its answer.** The Discovery page said only that the probe was sent.
- **The page for roles says what no assigned site means:** such a user can use every site
  of the organization. It also says how to limit a user.

### Changed

- **Deleting a VLAN asks first when gateways may still have it.** It is removed in FreeSDN
  only; its interface, address and DHCP scope stay on each gateway it was distributed to.
  The question names those gateways.
- **Devices of a controller that is not polled are "Unknown", not "Offline".** With Auto
  sync switched off, all of them were called offline after 30 minutes, and an alert could
  fire for devices that worked.
- **A plugin that is turned off can be updated,** and stays off. It had to be turned on
  for everybody first.

### Fixed

- **Accounts: an account with a short name or address can be edited again.** The form held
  the unchanged name to the rules for new accounts.
- **Accounts: a super administrator with an assigned site reaches every site,** also with
  an API key that has scopes.
- **Backups: a wrong site in an imported configuration no longer removes the right one**
  from a controller that is overwritten.
- **Cameras: the fast live picture works.** Its connection failed before it began, and
  every live view fell back to a slower picture.
- **Cameras: many cameras that do not answer no longer stop all pages.** A snapshot, a
  playback or an analysis kept a database connection while it waited, and a wall of 20
  cameras used up all of them on a small installation. The same happened when about 20
  live pictures were opened at the same moment.
- **Cameras: a clip that the recorder refuses is an error with its reason,** not a
  finished file of zero bytes.
- **Cameras: a player that cannot go on says why,** in plain words and in all three
  languages. A recording with a broken part ends with that message; it kept loading
  without end. One damaged picture does not end it.
- **Cameras: the access check knows the site grants.** It said "has access" of somebody
  whom every request for that camera refused.
- **Data: the check before an import tells the truth.** A UniFi, Meraki, CSV, JSON or YAML
  file was called valid, and its import always failed. The answer to a new export or
  import no longer waits for the whole job.
- **Discovery: a device without a MAC address keeps its entry under a new address.** An
  OPNsense, pfSense, MikroTik or OpenWrt that got a new address, or a TrueNAS with a new
  name, appeared as a second device, and the first went offline with its history.
- **Evidence: a hold that never started is started again.** It stayed "pending" for good
  when the message queue was down at that moment, and the recorder overwrote the footage.
  A hold that was cut off by a long outage is tried again too.
- **Evidence: several clips in one ZIP file no longer stop FreeSDN for everybody else,**
  and a download that is broken off leaves no half file behind.
- **Evidence: a hold whose file cannot be removed is kept, and says so.** The page said it
  was deleted, while the footage stayed in the folder.
- **Firewall: three wrong displays.** The Tailscale card of an OPNsense shows a stopped
  client, the end of a certificate is a date, and a gateway that was never asked reads
  "Unknown" instead of "Offline".
- **Health: a log database that is down is shown.** The page said "healthy" while no
  metric and no event was stored.
- **Logs: syslog lines with very long names are kept,** and SNMP informs get their answer,
  so the sender no longer repeats them.
- **OpenWrt: a wrong login is told as one,** also in the first minutes after a restart of
  the machine FreeSDN runs on.
- **Plugins: an install over a plugin that is off or failed does its upgrade step.** The
  files were new and the database was not, and nothing said so.
- **Switches: the ports of a profile are shown after the upgrade.** The number was 0 until
  the profile was applied again. A bulk restart whose answer is lost says that the switch
  may have restarted, not that it refused.
- **Tasks: a running task that is cancelled is not tried again** when it fails.
- **Webhooks: events in the first half minute after a restart of the machine are sent,**
  also when the list of webhooks could not be read at once.
- **WiFi: a VLAN that the controller refused is shown as refused.** The list, the details
  and the export name the VLAN that is still in use.
- **WiFi: a page that was open during the upgrade no longer changes the band** of a
  network when only its name is changed.

### API

- `DELETE /api/v1/firewall/vlans/<id>` answers 409 with the type `confirmation_required`
  when gateways may still have the VLAN; repeat it with `confirmed=true`.
- `PUT /api/v1/network/vlans/<id>`, `PUT /api/v1/network/wifi/<id>` and its `enable` and
  `disable` ask for `config:write`. The firmware routes ask for `firmware:upgrade`, also
  to stage and to apply an upgrade.
- `POST /api/v1/voip/phones/<id>/provision` and `POST /api/v1/voip/fleet/bulk/provision`
  answer 403 in read-only mode.
- `POST /api/v1/cameras/<id>/recordings/export` answers 502 with the reason when the
  recorder refuses the clip. `DELETE /api/v1/cameras/evidence/<id>` answers 503 when the
  file cannot be removed.
- `PUT /api/v1/enterprise/devices/<id>/config/overrides` answers 422 to the value `***`. A
  hidden value is now `***REDACTED***`, and sending it back keeps what is stored.
- `POST /api/v1/data/exports` and `POST /api/v1/data/imports` answer 422 to an unknown
  format or conflict handling, with the possible values.
- `GET /api/v1/health/` and `GET /api/v1/health/detail` have a component `logdb`. Their
  status code is still 200, and `/health/ready` is unchanged.
- An agent has the new field `needs_attention`, and `vlan_in_force` of a WiFi network is
  now also set when only one VLAN was refused. An operation on FreeSDN's own VPN that is
  refused for its site grants answers 403, no longer 502.

## [27.01.0-beta.4] - 2026-12-24 - Devices land in the right site, and an unfinished plugin update is undone

The fourth public beta of FreeSDN 27.01. FreeSDN asks before it sends a login to an
address on the internet, a device is adopted once and into the site that was meant, a
tunnel that is pushed again is changed in place, and a plugin update that does not finish
is undone. Pages say what could not be read, where they showed a zero or an empty list. It
is a beta: **back up your data before upgrading**, and report what you find.

### Upgrade notes

- **No database migrations since 27.01.0-beta.1.** Coming from an older version, the
  upgrade notes of the betas below apply as well.
- **A login goes to a public address only after a yes.** Adding, moving or testing a
  controller, a gateway or a phone system on the internet, and testing a phone there, is
  asked about; a script gets 409 and repeats the request with `confirm_public_host=true`.
  A camera or a recorder at a public address is refused at once; before, it was refused at
  its first read.
- **OPNsense: give the API key two rights.** Without "Diagnostics: Configuration History"
  FreeSDN cannot put the firewall back, so it asks before an alias change, and up to
  OPNsense 26.1 also before a rule or source NAT change; a VLAN distribution that needs
  one is refused. Without "Diagnostics: PF Table IP addresses" it does not notice aliases
  that were saved in OPNsense and never applied.
- **Proxmox: the account FreeSDN uses needs two rights.** Restarting or shutting down a
  node needs `Sys.Audit` on that node, because FreeSDN refuses while a running task would
  be cut off, such as a backup or a clone. Saving a cloud-init address needs the right to
  read the guest's configuration, `VM.Audit`.
- **Backups on S3: let the access key read objects, list the bucket and delete**
  (`GetObject`, `ListBucket`, `DeleteObject`). Without `GetObject` FreeSDN cannot confirm
  what is stored there: older full backups stay, and the storage location says why.
  Without `ListBucket` backups work, but S3 does not say when a file is missing, so
  FreeSDN may write a small test object, look it up and delete it. The connection test
  names the right that is missing.
- **With an HTTP proxy, add the names of your UniFi controllers to `NO_PROXY`.** When
  `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` is set inside the containers, a UniFi
  controller that was saved by its name is now reached by that name, so its address in
  `NO_PROXY` no longer keeps it away from the proxy. Leave the address there too: the test
  before saving can use it.
- **High availability: do not install, update or uninstall plugins while the API replicas
  run different FreeSDN versions.** An older replica does not announce a plugin update it
  is running, and a newer one would take it for one that was cut off and undo it.
- **High availability: the load balancer has new settings, and has to be started with
  them.** It waits longer for an answer, takes large uploads and holds 4096 connections,
  where 256 were enough for 128 open pages at most. `install.sh` starts it again. If you
  build and start with `docker compose` yourself, run `up -d --force-recreate ha-lb` once
  with your usual files, because Compose does not see that only this file changed. While a
  replica is lost, a change can be answered with 502 for a short time.
- **A controller or a phone system whose name has no address answers 502.** It was 400, as
  if the address were forbidden. The message says to check the name and the DNS server.
- **Ten wrong passwords in an hour sign an account out everywhere** and revoke its API
  keys, so its scripts need new ones. Counted are those asked for as proof on an account
  page, for a change of a password or a second factor. Five wrong codes do the same.
- **An automation writes only where its author may write.** A step of an automation rule
  or a Connection that changes something is refused at a site where the author has read
  access only. Look through the rules of people whose access is limited to sites.
- **Look at your anomaly rules.** A device alerts only after two unusual readings in a
  row. A rule with a very short window of its own fires only when the window holds at
  least three readings per device, or seven where it watches one device; without a window
  of its own, FreeSDN chooses one that fits.
- **Slack and Teams show the text of a message as it is written.** Links and mentions in
  `<...>` for Slack, and Markdown for Teams, appear as plain text, also in your own texts
  and templates. So the name of a device cannot become a link or a mention.
- **Check the send limits of your notification providers.** Emptying the field stored 0,
  which means no limit, without saying so. The page now says it, and an emptied field
  keeps its last number.
- **`device.updated` is sent only when something changed:** the name, an address, the
  model, the firmware, the controller or the site. It was sent for every device in every
  run, so do not use it as a sign of life; a change of the status has its own event,
  `device.status.changed`.
- **Staged changes with a setting FreeSDN does not know are refused.** On Proxmox such a
  setting was dropped without a word; on a MikroTik, `numbers` and names that begin with
  `.` or `!` or hold a space are refused. Discard such a change that was staged before the
  update, and stage it again.
- **A storage location that is in use keeps its backups.** It cannot be deleted, or
  pointed to another folder, bucket, port or TrueNAS, while backups would get out of
  reach, and a new address needs the login again. A TrueNAS that FreeSDN signs in to with
  a password is refused as a location, because it takes backup files only with an API key.
- **Some actions need another permission.** Putting a camera into a group or taking it out
  needs write access to the camera's site. Changing the settings of a firewall's
  configuration backups, or starting one, needs write access to its site; with read access
  the versions can still be read and compared. Testing a saved gateway without the
  certificate check that is saved for it needs `firewall.manage_rules`.
- **n8n: use the node 2.1.0 with this release.** The node 2.0.0 cannot restart a device or make
  a VLAN, because it sends neither the confirmation nor the site that FreeSDN asks for.
- **n8n: a step fails when FreeSDN says that the action failed,** where it ended green
  before; look at workflows that go on after such a step. "Get Clients" lists every client
  of the site, no longer the first 200.
- **Some values read differently, because they were wrong.** The load of an OpenWrt router
  was shown 65536 times too high, and a recorded tunnel of which FreeSDN knows only the
  public endpoint reads "not checked", no longer "connected". A ZFS pool shows the space
  that can be used, without the parity, and the capacity warning counts from it, so a pool
  can cross its warning level. When that space cannot be read for about an hour, the raw
  size counts again, and a new warning says so.
- **The menu shows only what a role may open.** Operators and viewers no longer see NVRs,
  and viewers no longer see Agents, Discovery, Drivers, Observability and Log Explorer. In
  the settings, site administrators no longer see SSO providers, nor AI providers without
  the right `ai.admin`. The server refused them these already.

- **Valkey hands its data to the disk by itself.** The two scripts that start Valkey now
  ask for a write to the disk every second, beside Valkey and not inside it. An
  `appendfsync` that you set yourself stays. In a high availability setup, each node takes
  this at its next start.
- **The first setup of a second factor asks for the password.** An account without a
  password needs a sign-in within the last ten minutes. An administrator who lost the
  second factor can be helped on the server with `manage.py remove-mfa`.
- **Omada: SNMP and syslog settings need `controller:write`,** as applying them already
  did. A custom role or an API key with `network:write` alone can no longer stage them.
- **`install.sh` keeps the overlays you start with.** It remembers the VPN overlay or the
  second server in a small file beside the env file, and stops before an upgrade that
  would drop one that is in use. The new option `--overlay` names one. Without `--tier`,
  it stops where the host runs Pro or Max, or where several env files are there, and
  names what it found.

### Security updates

- **Data exports and imports can be listed, read and downloaded only by administrators**
  of the organization.
- **Nobody can take somebody else's email address as a username.** A new username with an
  @ can only be the account's own address, and a custom role cannot take the short name of
  a built-in one.
- **The audit log records more:** password resets, a second factor switched on, off or
  reset, ended sessions, changes to organizations, roles, sites and sign-in providers, and
  data exports and imports with their downloads. A wrong code at the sign-in is recorded
  with its account.
- **Read access to a site stays read access.** It is no longer enough to give other people
  that site's cameras or to change the configuration backups of its firewall, and a camera
  group with cameras of sites an account cannot see cannot be deleted by it.
- **A stored login stays with the server it was saved for,** at a storage location as well
  as in the test of a gateway.
- **A staged change on a MikroTik reaches only the row that was checked.**
- **An ONVIF camera connection is checked again where it arrives.** One that ends at an
  address FreeSDN does not connect to is closed before anything is sent.
- **Tokens and keys that an error message quotes are hidden in the logs.** This concerns
  values that were pasted with a line break. Replacing such a token is sensible where old
  logs were shared with others.
- **Dependencies:** sanitize-html in the user interface of the Prometheus image is updated
  to 2.18.2 for GHSA-8g6g-w2rq-xcmc. Three more packages, used only to build or test, have
  fixed versions too.

- **MAC addresses and IPv6 addresses are shown in messages again,** where a part of the
  address looked like the name of a secret, and the name of a secret right after a line
  break is now recognised.
- **What a webhook cannot sign is not sent.** When its secret or its address cannot be read,
  because `SECRET_KEY` changed, the delivery fails with that reason, and the other webhooks
  still get the event.
- **The assistant keeps to the rights of the person who asks.** It shows automation rules
  and their runs only to administrators of the organization.
- **The audit chain holds for every number.** Some numbers are stored in another form than
  they were signed in, and such a record looked changed.
- **The public health address asks no worker.** Each call made every worker answer and held a
  database connection for a second.
- **VPN tunnel events are for people who may see both sites of the tunnel.**

### Added

- **An account that signs in only through SSO can switch its second factor off.** The page
  asked for a password that such an account does not have; it now takes a code from the
  authenticator app or a backup code. The forms to change a password are gone for such an
  account.
- **An account without an organization can be given one.** Somebody who registered where
  there are several organizations saw nothing; the Users page marks such an account, and a
  super administrator chooses the organization.
- **"Resolved, not settled" is a state of an alert.** An alert about an OPNsense that a
  change locked FreeSDN out of can be resolved by an automation, or by somebody who may
  not change the firewall. The page then says that a person who may still has to resolve
  it.
- **A Proxmox change whose outcome stayed unknown can be marked as resolved.** A backup,
  restore, snapshot, clone, power action or move to another cluster held its guest back
  for good. A move to another cluster is now followed to its end.
- **Camera groups can be edited.** A save changes only the cameras that were put in or
  taken out; before, it also took out those of sites the editor cannot see.
- **A device that waits for its adoption offers it on its page,** with the reason when an
  earlier try failed. The button is there only where the server would take it.
- **Each VPN configuration of a site can be tested,** not only the primary one.

### Changed

- **A tunnel that is pushed again is changed in place** on a MikroTik, an OPNsense and a
  pfSense. FreeSDN removed its side and made it new, and what was set by hand on it was
  lost or left dead. It now changes only what differs, and the undo puts the old values
  back. On a pfSense there is no undo when the push changed the side's own key, and taking
  the endpoint away there makes the peer new, so a preshared key set by hand has to be
  entered again. The answer says both.
- **OPNsense: FreeSDN asks before it loads somebody else's aliases.** An alias that was
  saved in OPNsense and never applied took effect with FreeSDN's next alias or WireGuard
  change, and before OPNsense 26.1 with every change that reloads the rules. FreeSDN now
  names it and asks, or refuses where nobody can be asked, as in a VLAN distribution. It
  finds aliases of addresses, networks and ranges, and those that were switched off.
- **MikroTik: more ways to cut FreeSDN off are asked about or refused.** Switching on an
  interface brings its routes back, so it is asked about. The VLAN page and the undo of a
  distribution no longer delete the bridge VLAN entry by which FreeSDN surely comes in.
- **A message of an automation says what happened.** An action without a text of its own
  sent an empty one; it now names the rule, the event, the device and the site.
- **An incident rule on an event that FreeSDN does not store is refused.** It was saved,
  shown as active and never opened an incident. One that exists can still be renamed or
  switched off.
- **Everybody who is signed in sees that read-only mode is on.** Operators had no sign of
  it and did not see why a change was refused. The link to the switch is shown only to
  those who may use it.
- **A change to many rows takes the rows that are shown and gives one message,** with the
  names that failed and why. Rows that a search had hidden were changed too on some pages,
  and turning PoE off for several ports now asks first.

- **A WiFi edit sends only what it is about.** On Omada, a saved form sent the name, the
  security, the band and the VLAN again each time. A band that FreeSDN does not know is
  refused; 6 GHz alone was sent as all three bands.
- **OPNsense: FreeSDN asks before it loads a WireGuard change that brings waiting
  firewall changes with it,** and before it starts the traffic shaper with waiting
  changes that would cut it off. A site-to-site tunnel is refused before its first side
  is written. After a WireGuard change FreeSDN looks whether it still gets in, and
  raises a critical alert when it does not.
- **A discovery and an adoption wait for a busy controller.** An adoption that met one failed;
  it now tries again for up to an hour and says what it waits for.
- **A restart of FreeSDN checks first.** `install.sh` looks at the disk, the configuration
  and the images before it stops anything, and a slow start of the database step gets up
  to 30 minutes. The watchdog leaves a service alone while it starts.

### Fixed

- **Accounts: a sign-in through a provider** no longer fails when the provider's clock is
  up to 30 seconds ahead. A full vault backup can be confirmed with an Active Directory
  account, and an emptied logout address or scope list of a provider is removed.
- **Accounts: the list of users opens again** where one account has a very short username
  or an address that ends in `.local`.
- **Accounts: forms offer what the server takes.** For an SSO provider, an organization
  administrator was offered "Admin" as the default role, which the server refuses, and
  "Site admin" was missing. The form for a new password names the rules it misses, and
  after too many wrong passwords the sign-in page says why you were signed out.
- **The audit log's filter finds every new, changed or deleted thing.** "Create", "Update"
  and "Delete" left out API keys, controllers, stored logins and more, in the list and in
  the CSV file, and did not say so.
- **Alerts: an anomaly rule judges every device.** It looked only at the device that was
  read last, and raised alerts about healthy ones. The alert now names the devices that
  are off.
- **Alerts: smaller corrections.** A threshold rule looks past the first 1000 devices, a
  text that is too long for Slack is cut, where Slack refused it, and a reopened incident
  stays open.
- **SLA reports keep their turn.** A report that was due is no longer lost when its
  schedule is saved or approved again, and a period is not reported twice. When a weekly
  one moves to another day, the days in between are reported too.
- **Automation: a new device is announced after it is stored.** A webhook or an automation
  that asked for it at once was told that there is none. The steps of a Connection keep
  their numbers after one failed.
- **OPNsense: a load says what it knows about the way back.** When FreeSDN does not know
  the configuration from before a waiting change, it asks before the load and names the
  history entry to restore by hand, where it finds one. A second lockout with another
  cause gets an alert of its own, and a VLAN distribution that would be stopped by an
  earlier one is refused before its first step.
- **A MikroTik rule edit is made whole or not at all.** An edit that cleared something was
  several requests, and when the router refused one of them, the rule stayed half changed
  or switched off. On a router with a full routing table, a confirmed change is no longer
  told to try again each time.
- **A tunnel that was renamed by hand keeps its peer.** On an OPNsense, a pfSense and a
  MikroTik, FreeSDN took it for a missing one and removed its peer while it was running. A
  push or a removal now leaves it alone and names the tunnel.
- **An edit on a gateway keeps the rest.** On an OPNsense, an edited VLAN could get a new
  device, and the edit of a cron job was refused. On a pfSense, addresses keep their
  descriptions, and on a MikroTik, changing one of two NTP servers leaves the other.
- **Gateway pages say what could not be read,** with a retry, and a passed connection test
  shows what the server adds to it. A slow configuration download costs only the rules of
  an OPNsense, not its whole sync, and is tried again after half an hour. An OpenWrt login
  that lacks a right is no longer called a wrong password.
- **Pages of an Omada gateway show what they left out.** The VPN page shows the settings
  of each protocol; a site with a WireGuard interface and no peers read "Nothing
  configured". The result of a speed test is waited for, a minute at most, where it was
  read once after three seconds.
- **Pending changes are easier to find.** The page stays in the menu while the Firewall
  module is off, because changes of Proxmox, TrueNAS and other devices wait there too.
  From Gateway System it opens with the controller's own changes, where it asked for a
  site, and a factory reset or a firmware upgrade is no longer called "create".
- **MikroTik and UniFi pages show values they left out:** MikroTik DNS entries of every
  type and lists longer than 200 rows, where UniFi static routes go, and UniFi rules that
  allow but were shown as "deny".
- **Configuration backups: a shorter interval counts from the last export.** It waited for
  the date of the old one.
- **Backups: a delete no longer hangs on a dead network mount.** It ends after 20 seconds
  with the reason, and the deletes in one folder take turns.
- **Backups: a file that its storage does not have is not taken for deleted.** The record
  stays until you forget it. An S3 key that may not look, or a TrueNAS whose dataset is
  locked, does not count as a missing file, and the message says what is wrong.
- **Backups: the cleanup keeps the only complete copy of a schedule,** and an older full
  backup goes only when the newer one was seen. Backups stay reachable when their server
  gets a new address, and a slow S3 storage no longer holds up the whole server.
- **Backups: the page offers what the server takes.** Backups can be kept for up to 3650
  days and up to 1000 of them; the page stopped at 365 and 100. A schedule can use the
  time zones of the setup and the browser's own, where nine were offered.
- **Storage: a pool without redundancy says so.** A stripe had the same check mark as a
  RAIDZ2.
- **Plugins: an update that fails or does not finish is undone.** An upgrade step that
  failed was only logged, and the page said "upgraded". The version before now comes back,
  also when FreeSDN was restarted in the middle, and a failed update can be repaired by
  updating again.
- **Plugins: a step that hangs no longer blocks an update, a disable or an uninstall.**
  Each has a time limit, so the page gets its answer. While a plugin is being updated,
  other changes to it are refused, and when only its start fails, the page says that it is
  installed.
- **Plugins: a request that is refused is not a failure of the plugin.** A person without
  the right for it, or a wrong value, counted as one, and the plugin could be paused for
  everybody. The answer now says what was refused.
- **Plugins: what a plugin stores while it starts or stops is kept.** It could be lost
  when FreeSDN itself was started or stopped.
- **High availability: a change goes to one API replica only.** A slow one could be sent
  to the second replica too, and so reach a device twice. Slow answers no longer take a
  healthy replica out of use, and uploads over 1 MB work.
- **Editing a Proxmox guest changes only what you changed.** Saving a description could
  change the number of cores, and a new cloud-init address removed the gateway and the
  IPv6 address, in a staged change too. An address is not saved over a change that
  somebody made in Proxmox at that moment. Emptied tags and descriptions are removed, and
  "Backup now" without compression runs.
- **Proxmox: a move that deletes the source is refused while the guest waits for a
  restart,** because its saved changes would be lost.
- **Proxmox: a read that failed gives the reason,** where the page said "not found", and a
  VM without a running guest agent says so. The backup age report names the storage it
  could not read. A firewall rule edit that empties a field is refused; it was reported as
  done.
- **A Hikvision camera takes what was drawn, and a save changes only what it names.** The
  first mask, line or area on a camera was not taken over as drawn, and a save could set
  other values, such as the sensitivity, to a default. A privacy mask with fewer than four
  points, a line with one, an area with fewer than three and an unknown direction of a
  line are refused; they were left out, and the save was reported as done. A line that
  watches both ways is shown with its arrows.
- **Cameras: buttons for evidence are active only for those who may use them.** In
  multi-playback, operators and viewers could press them, and the server refused.
- **Cameras: a recorder that does not offer something says so.** The storage, the channel
  status and the holidays of an ONVIF recorder looked like a failed read, with "Try
  again".
- **Phones: after a restore a phone keeps what works.** It keeps its extension, phone
  system and template when those of the backup do not come back, and the report names
  every phone once, with the reason. A move to another site says when the extension was
  not linked again.
- **A device is adopted once, and into the site that was meant.** One that is in use on
  its controller, or being adopted there, gets no second adoption. A job looks again right
  before it sends one, and asks for the device when the answer was lost.
- **A device that two controllers list stays where it is.** They took it from each other
  at every run. A failed UniFi adoption can be sent again, and Discovery marks hosts that
  are in FreeSDN already.
- **The pages of a switch show this switch only.** The events and alerts of an Omada
  switch were those of its whole site, and a failed read looked like "nothing configured".
  Ports, PoE and errors that nobody reported read "unknown", not 0.
- **The network map says when it leaves devices out.** It shows 500 at most, network gear
  first; before, phones could be shown without their switch. Links of an Omada device that
  could not be read stay.
- **VPN status says what was checked.** A tunnel that its service reports as down is no
  longer healthy because its address answers another way, and one lost ping of a public
  endpoint is no outage. An edited configuration is unchecked until its next test, and an
  IPv6 endpoint typed without brackets keeps its port.
- **The VPN page offers the next step.** A tunnel whose keys were just made offered only
  Disable; it offers Enable now. The dialog says what the deletion of a connection does:
  WireGuard, OpenVPN and NetBird are taken down, Tailscale stays connected. Up to 200
  connections are listed, no longer the first 50.
- **A name server that does not answer no longer holds up the whole server.** FreeSDN
  looked up the names of controllers, gateways, phone systems and cameras in a way that
  made every other request wait.
- **"Some data failed to load" is gone where nothing failed.** Operators and viewers saw
  it on every visit of the dashboard, and everybody did while the camera module was off.
- **A page stays when a refresh fails.** One failed read replaced the whole page, said
  "not found" or closed an open dialog with what was typed in it. The page now says that
  it could not refresh, and how old it is.
- **Pages follow live changes again.** Messages about networks, gateways, backups,
  Connections, overlay networks and Omada never reached the open page. Lists offer what
  was added a moment ago, and the counts of alerts and incidents agree everywhere.
- **Forms save what was typed.** 70000 typed as a port could be saved as 7000, and an
  emptied number as 0. The result of a connection test goes away when the values change,
  and a double click sends a request once.
- **Filters find what they name.** "5 GHz" on the WiFi page left out every network on 2.4
  and 5 GHz. There is a choice for 6 GHz, for acknowledged alerts, and for more states of
  access points, cameras and recorders.
- **A message stays as long as it takes to read it.** A long one was gone after a few
  seconds.
- **Small fixes.** A PoE schedule gives way to an edit, an import updates the address and
  the time zone of a site, and agent releases can be published over plain http. Call
  History says which phone system gives no call records. The uplink ports of a 48-port
  UniFi switch can be set, and the form of a WhatsApp provider says that alert rules
  cannot send through it. More texts are translated into Spanish and Chinese, such as the
  form for a storage location, the audit log has a word for each action, dialogs, filters
  and the flow of a Connection fit on a phone, and labels and progress bars work with a
  screen reader.

- **Queued jobs survive a kill of Valkey on a very slow disk.** Under heavy writing, Valkey
  could wait for the disk so long that it was stopped, and jobs of the last seconds were
  lost.
- **WiFi and settings of Omada and UniFi: what is saved is what was meant.** The settings of
  an Omada controller are read, sent whole and read back. The page says which VLAN a
  network really uses. On UniFi, a DHCP range moves with its subnet, and QoS rules, traffic
  rules and traffic routes keep the settings that FreeSDN does not show. A read that this
  Omada version does not have says so, instead of "cannot be reached".
- **Switches: a part of a list is not taken for all of it.** Link groups and port profiles
  that a controller did not send yet were removed. A port profile that belongs to a
  controller can no longer be edited here, because the next sync read it back. When the
  answer to a restart is lost, the page says that the outcome is unknown.
- **Lists open with odd stored values.** One site, controller, device or camera rule with a
  value outside the limits took the whole list away. Names and addresses such as
  `jo@corp.local` from a directory are accepted at the sign-in.
- **The last three tries for a password or a code say how many are left.**
- **OPNsense and pfSense: counters and routes.** Interface counters come from the interface
  itself, and are empty when the firewall gives none; they were those of one address. A
  static route takes the address of a gateway and saves its name.
- **Log collector: lines and counts are as they arrive.** A syslog line of an unknown form
  keeps its text and severity, UniFi access points keep their name, old records are
  deleted in small steps, and the status says how many packets were dropped and why. One
  impossible flow record no longer drops the others.
- **Analytics counts what is there.** Clients online now and clients seen in the range are
  two numbers, deleted sites and devices and closed alerts are left out, and percentiles,
  top issues and the SLA trend are right.
- **Catalogue plugins say what happened and do nothing twice.** All but Hello World have a new
  version. They no longer send a ticket or a device twice after a lost answer, name what they
  skipped and why, and keep an alert open until the problem is over.
- **Pages wait for a busy server.** Too many requests or a restart of FreeSDN ended the
  session and showed the sign-in page.
- **Edge agent and high availability: a failed standby copy is made again,** and a backup copy
  to another place is tried again after ten minutes.

### API

- New query parameter `confirm_public_host` on the add, change and test routes of gateways
  and phone systems, the connection test and site lookup of controllers, the test routes
  of phones, `POST /api/v1/voip/fleet/bulk/connect`,
  `POST /api/v1/discovery/test-credentials` and the controller steps of the setup. The 409
  has the type `confirmation_required`, now also where a controller is saved.
- `confirm_cut_off` is also taken by the routes for firewall rules, bulk rule changes,
  source NAT and aliases of a gateway.
- `DELETE /api/v1/backups/<id>` answers 423 while other deletes in the same folder run:
  try again. It answers 503 when the folder does not answer or the storage does not have
  the file; the record stays.
- New 409: deleting or moving a storage location that is in use, a change to a plugin that
  is being updated, a plugin update by upload to the version that already runs, and a new
  email for an account whose username is the old address (send both). When only the start
  of a plugin fails, the answer is an error whose text says that the plugin is installed.
- New 422: a firmware job with `scheduled_at`, which ran at once; an incident rule on an
  event that is not stored; and null for a field that cannot be empty of an account, a
  webhook or a Connection. A staged change with a setting that FreeSDN does not know gets
  400 (Proxmox, MikroTik).
- Failed reads are errors: 501 for a read that a switch's controller or a recorder does
  not have, 502 for a read that failed on a controller or on Proxmox, and 409 for a live
  page of an Omada controller without a login. Proxmox reads answer 404 only when Proxmox
  says that the object does not exist.
- What a plugin refuses a person gets 403, 404, 409 or 422, no longer 500.
- A save of a camera's masks, lines, areas, face detection or schedule keeps every setting
  that is left out or null; for one left out, a default was written before. Too few points
  and an unknown direction get 400.
- Null instead of a made-up number: `ssid_overrides` of an access point that was not read,
  PoE totals and `client_count` of a controller, `total_errors` of the ports in
  `GET /api/v1/analytics/dashboard/enterprise`, `tagged_ports` and `untagged_ports` of a
  switch's VLANs, and `health_pct` of a VPN connection whose tunnel no check has looked
  at.
- New fields: `can_be_adopted` of devices and access points, `is_live` of an access point,
  `truncated` and `max_nodes` of the network map, `still_to_settle` of an alert,
  `has_local_password` in `GET /api/v1/auth/me`, `unreplayed` in the dead letters of a
  webhook, and `unread` in `GET /api/v1/vpn/discovery`.
- `PATCH /api/v1/cameras/groups/<id>` takes `add_camera_ids` and `remove_camera_ids`.
  `camera_ids` replaces only the cameras the caller can see, and gets 409 when these are
  more than 500.
- `POST /api/v1/auth/mfa/setup`, `/disable` and `POST /api/v1/users/<id>/mfa/reset` take
  `code` from an account without a password. Too many wrong passwords or codes get 429 and
  end the sessions.
- `POST /api/v1/vpn/sites/<id>/test` takes `config_id`, and `PATCH` of a user takes
  `organization_id` for an account that has none. In a cloud-init address, `gw=` removes
  the gateway; one that is not named stays.

- A question answered with 409 `confirmation_required` names the parameter that answers it in
  `error.confirm_with`, on most routes that ask.
- New: `vlan_in_force` of a WiFi network, `clients.wired` in
  `GET /api/v1/analytics/dashboard/enterprise`, `dropped_lookup_failed` in the status of the
  collector, and `skipped` in the answer of `POST /api/v1/discovery/topology-edges/batch`.
- `POST /api/v1/ztp/jobs/<id>/retry` answers 409 while another job adopts the device, and
  `DELETE /api/v1/tasks/<id>` says in `revoked` whether the task really ends.
- `POST /api/v1/backups/restore` answers 422 to `target_site_id` and `target_device_ids`. Both
  were ignored, and everything was restored. This is so since 27.01.0-beta.3.
- `POST /api/v1/auth/mfa/enable` says how many tries are left, and answers 429 at the fifth
  wrong code.

## [27.01.0-beta.3] - 2026-12-23 - The wizard adds controllers, and FreeSDN asks before it cuts itself off

The third public beta of FreeSDN 27.01. The setup wizard can add a controller again,
and FreeSDN asks before it makes a change that could cut it off from a MikroTik or an
OPNsense. Every module was gone through for this beta, which fixed several hundred bugs;
the ones you are most likely to meet are below. It is a beta: **back up your data before
upgrading**, and report what you find.

### Upgrade notes

- **No database migrations since 27.01.0-beta.1.** Coming from 26.12.0, the upgrade
  notes of 27.01.0-beta.1 below apply unchanged.
- **LDAP sign-ins no longer follow referrals.** If your directory refers FreeSDN to
  another server, set the provider's LDAP URL to the server that holds the accounts,
  or to a global catalog, **before you update**; or make sure that an administrator
  can sign in with a local password. After the update the provider's connection test
  names the server, and if nobody can sign in, this makes a local administrator, in
  the folder with `docker-compose.yml` (`<tier>` is `lite`, `pro` or `max`; with a
  plain `.env` file leave `--env-file` out). It asks for the password:

  ```bash
  docker compose --env-file .env.<tier> exec api python scripts/manage.py create-user --email you@example.com --username you
  ```

- **32 settings of the environment file take effect for the first time.** The compose
  file never passed them on, among them `ALLOW_REGISTRATION`, `RATE_LIMIT_ENABLED`,
  `ENFORCE_ORG_QUOTAS` and the password rules. Look through your `.env.<tier>` before
  you update; the installer lists the ones that differ from the default.
- **`docker-compose.override.yml` is used** by `install.sh` and `start.sh` where it
  exists.
- **FreeSDN does not start with the wrong encryption key.** When three or more stored
  secrets do not open and none opens under the present key, the start stops and says
  so. `ALLOW_CREDENTIAL_KEY_MISMATCH=true` starts it all the same.
- **Camera scene labels need the AI switch.** They are made only with
  `LLM_GLOBALLY_ENABLED=true`, an AI policy of the organization and budget left.
  Administrators of an installation that labelled scenes without these get one notice.
- **Guest commands are split into the program and its arguments.** Put quotes around a
  path with spaces. A command staged before the update that would now run differently
  is refused and has to be staged again.
- **Some actions need another permission.** Starting a gateway backup or restarting a
  gateway service from the diagnostics needs `firewall.manage_rules`. Resolving a drift
  event with "reapply" and importing VLANs in the import wizard need
  `gateway.distribute`. Locking a recording needs `cameras.manage`, and searching
  recordings across sites needs `cameras.playback`. Site groups are changed only by
  accounts that are not limited to sites.
- **API keys no longer register edge agents or create users.** Both need a signed-in
  person.
- **A VLAN that is made through the API needs a site** (`site_id`). (Corrected with
  27.01.0-beta.4: this line spoke of an n8n node that was not published.)
- **Ring groups made earlier without a prefix** may carry "ringall" as their name prefix
  on the phone system. Clear it there.
- **Sites filled by a controller show a real health value for the first time**, and SLA
  rules on health start to count.

### Security updates

- **The SIP passwords of accounts 5 and 6 of a Grandstream phone are hidden** like the
  others, when they were set by hand in the settings of a phone or a template, and stay
  out of a normal backup. Backups made before may hold them: delete those files or change
  these two passwords.
- **A crafted OpenVPN file is refused.** It could carry settings past the check into the
  optional VPN container.
- **A directory sign-in stays at the directory.** FreeSDN signed in at a server that a
  referral named, with the same password. The connection test also says when `ldaps://`
  runs without a check of the certificate, and every refused sign-in gives the same
  answer.
- **Audit records name the user and the address** for every change made through the API,
  also for calls on a phone system. The key of the audit log can be changed.
- **The metrics collector no longer writes the SNMP community to its log.**
- **The library for ONVIF cameras, zeep, is updated to 5.0.0** for CVE-2026-150361. FreeSDN
  does not use the part with the flaw, the check of signed messages.
- **After a restore a phone's SIP password goes only to the server it belongs to.** Where
  that is not possible, the report names the phones.
- **Accounts limited to sites** see and change incidents, SLA policies, alerts and devices
  only at their sites; a few lists showed more than that.

### Added

- **FreeSDN asks before it could cut itself off.** On a MikroTik, a change to a rule, an
  address list, a route, an interface, a WireGuard peer or a tunnel that FreeSDN may come
  in by is asked about first, on the gateway's page, for staged changes and for VLAN
  distributions. The delete of what surely lets FreeSDN in is refused. On an OPNsense, a
  restart, a firmware update and every change that reloads the rules is asked about while
  the firewall holds a saved change that cut FreeSDN off, also when somebody made that
  change in OPNsense itself. When FreeSDN could not get in again after such a load, or got
  in again but no longer has a state to go back to that surely lets it in, it refuses
  further rule changes until the alert about it is resolved: remove the change that blocks
  FreeSDN in OPNsense first.
- **Notifications have backups.** When a channel has several providers, the default one
  sends, and the next one only when it fails or is at its own limit, so nobody gets a
  message twice. Alerts reach Discord and ntfy.
- **"Unknown" is a state of its own.** A device that nobody could read for 30 minutes is
  no longer shown as online, and sites and controllers count such devices apart.
- **Every port of a change to many ports has its own outcome**, and a restart command
  whose answer was lost says so instead of "failed".
- **The adopt dialog asks when the chosen host may be a device FreeSDN already knows**,
  and a device adopted by its address is found again by the next scan.
- **A running Proxmox container can be moved to another cluster** with a restart.

### Changed

- **Omada controllers with several sites:** a change that names no site is refused, with
  a hint to set the site mapping; before, it went to the first site. A device that was
  moved to another site is found there, and pages about a whole site say which one.
- **A new Omada device is adopted only into a site that was named**, by you, by the
  auto-adoption rule or by the site mapping. When several sites list it and none was named,
  nothing is sent and FreeSDN says what to do; before, it could end up in the wrong site.
- **A site-wide reboot or firmware job takes switches and access points only.** Everything
  else is chosen by hand.
- **MikroTik and OpenWrt:** a new DHCP range gets a lease of one day when none is set.

### Fixed

- **The setup wizard adds controllers.** Its connection test sent an empty site, which the
  server refused, and Omada is asked for its sites at the address that was tested.
- **Confirmed changes can be applied from the page.** Restore, prune, rollback and convert
  to template on Proxmox, firmware, forget and factory reset on Omada, and the delete of an
  OPNsense backup asked for a confirmation that the page could not give.
- **Switch ports on Omada take what was set.** PoE, VLAN and port settings are sent in the
  form the controller accepts and are read back; it answered "Success" and dropped most of
  them.
- **PoE schedules switch every switch.** One controller that did not answer could keep a
  healthy switch from its turn for the whole time window. A switch that leaves its device
  group, or whose group is deleted, while its ports are off gets its power back.
- **Changing a FreePBX extension keeps the rest of it.** A change of the name, the caller ID
  or the voicemail PIN no longer gives it a new SIP password or clears its ring time. It
  needs the phone system's AMI login with the class `system`. An extension with an emergency
  caller ID is not changed, because FreePBX would clear that. A lost answer or a restart of
  FreeSDN no longer loses the change. An inbound route keeps its other settings.
- **A forgotten device stays forgotten.** An automatic rule adopted it again, also after its
  record had been deleted. Adopting a device from its page works again.
- **Scans no longer mark devices as missing** when they reached nobody in a network, came
  late or were cut short.
- **A stored login that cannot be opened no longer stops every backup.** Undoing a restore
  puts the addresses back where the login is still the same one, and the report names what
  stayed. An old complete backup is deleted only when a newer one is there to read.
- **A rule change no longer locks FreeSDN out of an older OPNsense for good.** Up to
  OPNsense 26.1 the firewall's own rollback puts back rules and source NAT, but no alias
  and no port forward. FreeSDN now guards such a load itself, and puts all of it back.
  This needs an API key with the right "Diagnostics: Configuration History": without it,
  nothing is put back on these versions.
- **An edited WireGuard peer stays on its server on an OPNsense.** Every edit of a peer
  took it off its server and ended its tunnel, and the page said it was updated. A peer
  that lost its server this way in 27.01.0-beta.1 or beta.2 stays without one: open it,
  pick the server and save.
- **An edited WiFi network on an Omada keeps its VLANs, and a new VLAN takes effect.** Any
  edit, a rename too, turned the VLANs off where a network has several, a range or one
  chosen by network. A changed VLAN was saved on the controller, but the old one stayed in
  force. The page said both were done. After the update, look through your WiFi networks:
  once the controller has been synchronized, FreeSDN shows the VLAN in force. Pick the
  VLAN again where the old one is shown, and set VLANs that are gone on the controller.
- **A distributed VLAN keeps the DNS servers it asks for on an OPNsense with Kea.** Kea
  replaced them, and another gateway, with the firewall's own address at the next save of
  its settings. FreeSDN now switches "Auto collect option data" off for a subnet with DNS
  servers or a gateway of its own. That option also handed out the firewall as NTP server,
  which such a subnet no longer does: add it in OPNsense (Services > Kea DHCP) if clients
  need it.
- **Exporting a camera clip or downloading a file held as evidence no longer holds up
  everybody else.** Until such a file was sent completely, every action that is recorded
  in the audit log waited, and signing in took ten seconds longer and was not recorded.
  On the lite tier about 20 waiting requests stopped the whole interface. The record is
  now saved before the first byte, and without a record the file is not handed out.
- **Open live pictures no longer use up the database connections.** Each held one for as
  long as it was open: a wall of about 20 cameras stopped every other page on the lite
  tier.
- **MikroTik address lists with a space or a sign in their name** are read again.
- **TrueNAS 24.10 and older accept an API key.**
- **NetBird stays connected.** The VPN container deleted its interface.
- **Clearing a VLAN's DHCP range clears it**, and a VLAN is not saved with one end of a
  range.
- **An import says why a row was refused**, for example because its MAC address is taken.
- **One press of Ctrl+K opens the command palette.**

### API

- `GET /api/v1/auth/me` has a new field `site_access`: null for a user who is not limited
  to sites, else each granted site with `read`, `write` or `admin`.
- Sites, organizations and controllers answer `unknown_device_count`.
- A change that needs a confirmation answers 409 with the type `confirmation_required`;
  send it again with `confirmed=true` (MikroTik) or `confirm_cut_off=true` (OPNsense).
- In `PATCH /api/v1/firewall/vlans/<id>`, `null` or an empty string for `dhcp_range_start`
  and `dhcp_range_end` clears the range and deletes its DHCP scope records. Leave both
  fields out to keep it.
- The batch restart and batch firmware upgrade of a controller's devices say for each one
  `outcome`: `accepted`, `rejected`, `unknown` or `not_attempted`. A second restart of the
  same Omada device within a minute gets 429.
- New: `GET /api/v1/sla/report-schedules/email-providers/`, the verified email providers a
  report schedule may use.
- Confirming that a discovered host is a device you have needs `device:update`.

## [27.01.0-beta.2] - 2026-12-22 - Pro and max installs build again

The second public beta of FreeSDN 27.01. Pro and max installs of beta.1 stopped at
the Prometheus image build after a new dependency advisory; this beta fixes that and
the bugs found since. It is a beta: **back up your data before upgrading**, and
report what you find.

### Upgrade notes

- **No database migrations since 27.01.0-beta.1.** Coming from 26.12.0, the upgrade
  notes of 27.01.0-beta.1 below apply unchanged.
- **Turning on an extension's voicemail needs its PIN.** FreePBX only turns voicemail
  on with one, so FreeSDN refuses the change without it.

### Security updates

- **Every base image and build tool is pinned.** Each image FreeSDN builds names
  its base as `tag@sha256:...`, so a tag moved on a registry no longer changes
  what an install builds; the OS package refresh at install still applies. The
  npm and pnpm the builds install come from registry tarballs checked against a
  pinned checksum, and Poetry with every package it needs from a file of hashes. An env
  file that sets `POSTGRES_VERSION`, `VALKEY_VERSION`, `PGBOUNCER_VERSION` or
  `HA_NGINX_VERSION` replaces the pinned default with its own tag: remove the
  setting to build the pinned base.
- **The NetBird VPN client links grpc-gateway 2.29.0.** The client FreeSDN builds
  from source carried grpc-gateway 2.26.3, where an HTTP method override could get
  past method-based access rules (CVE-2026-37236).

### Fixed

- **Pro and max installs build again.** A new advisory for parse5 (CVE-2026-133245),
  which only the Prometheus web UI's tests pull in, stopped the Prometheus image build
  at its dependency audit. The UI lock pins parse5 8.1.1, and that audit moved out of
  the image build into FreeSDN's own CI, where it still blocks a release: a new
  advisory can no longer stop an install.
- **LogDB maintenance jobs no longer report failed on PostgreSQL 18.7.** The
  LogDB image carries TimescaleDB 2.30.3, which fixes the upstream defect that
  recorded every retention, compression and aggregate-refresh run as failed
  although its work completed. The API's start updates an existing LogDB from
  2.30.1 or 2.30.2 to 2.30.3, straight on the LogDB server (also on the max
  tier, where the app otherwise goes through PgBouncer), and then ends the
  LogDB's other sessions, which reconnect on the new version. 2.30.1 and 2.30.2
  stay in the image for exact restores of older backups.
- **Omada 6.2 controllers take SSIDs again.** A new SSID on a 6.2 controller was
  refused with "General error." because the request lacked the rate control
  settings 6.3 fills in itself. Turning an SSID on or off is refused before anything
  is sent on 6.2 as on 6.3, where it is set per access point, and an SNMP contact or
  location, which 6.2 does not have, is refused before the rest of the change is
  made.
- **FreePBX ring groups keep their members.** Ring groups read over the FreePBX API
  application now keep their number, members and ring time, and a ring group
  removed on the PBX leaves FreeSDN at the next sync.
- **A PBX sync keeps what it could not read.** When one part of a PBX sync (trunks,
  queues, IVRs and the like) cannot be read, the last good list stays instead of
  being emptied, and the PBX's configuration shows the error with it.
- **FreePBX extensions made through the API keep their settings.** The display name,
  caller ID and voicemail settings of an extension created or changed through the
  extensions API now reach FreePBX; before, FreePBX got only the number. Voicemail is
  turned on with its PIN, so turning it on without a PIN is refused, as is a SIP
  password, which FreePBX makes itself. A PBX sync now shows each extension's voicemail
  as FreePBX has it, where it showed voicemail on for every extension.
- **Grandstream phone checks read every SIP account.** The connection test showed
  the second to fourth accounts with their fields mixed up and never showed the
  fifth and sixth; it now reads all six where the phone keeps them.

## [27.01.0-beta.1] - 2026-12-20 - First public beta

The first public beta of FreeSDN 27.01. It closes about 1,500 bugs found since
26.12.0, so new installs get it: `main`, the `beta/27.01` branch and the
`v27.01.0-beta.1` tag all point at it; each later beta moves `main` and
`beta/27.01` forward. It is a beta: **back up your data before upgrading**,
and report what you find.

27.01 is about proof on real gear: most adapters' writes were exercised
against real devices in a lab (changed, read back on the device and put
back), and the labels on each adapter now say what was proven and what was
not.

### Upgrade notes

- **Database migrations 037 to 077** run on the first start. Take a backup
  first: going back to 26.12.0 means restoring it.
- **The /actions API area and event subscriptions are retired** and answer
  410 Gone, naming the route to use instead; the routes go in 27.02.
- **UniFi Protect is hidden in 27.01.** Its code stays; it returns once it is
  proven on real gear.
- **Read-only mode now also blocks live actions**: camera pan, tilt, zoom,
  presets, patrols and two-way audio, and FreePBX originate, hang-up and
  transfer. Stopping a pan or a patrol is still allowed.

### Adapters: what was proven on real gear

- **Core writes proven on real gear:** pfSense, TrueNAS and FreePBX.
- **Writes partly proven** (each adapter's page lists which): OPNsense,
  MikroTik RouterOS, OpenWrt, Omada, UniFi Network, Proxmox VE, Hikvision,
  ONVIF cameras and Grandstream phones. The rest of their writes are gated and
  tested without real-device proof yet, and say so.
- **OPNsense 26.7** removed the rollback savepoint FreeSDN relied on before
  loading firewall rules; rule loads now go through FreeSDN's own lockout
  guard and put back what was running if the load fails.

### New

- **Gateways:** WireGuard and OpenVPN on pfSense and OPNsense from the gateway
  page, which shows them on MikroTik; site-to-site WireGuard tunnels on all
  three through the API; MikroTik IPsec
  (read, and staged proposal writes), diagnostics, logs, ARP and IP services;
  editing and moving firewall rules; OPNsense source NAT, traffic shaper and
  static routes; OpenWrt source NAT and static routes; the VPN page says why a
  tunnel is not coming up; Tailscale can log in to a control server such as
  Headscale.
- **Hypervisors and storage:** Proxmox VE 9 HA rules (read and write); node
  reboot and shutdown confirmed from the cluster; TrueNAS pool creation from
  unused disks, staged.
- **Cameras:** the recorder's measured clock error is allowed for on playback
  and shown; a Hikvision camera's NTP server can be set; ONVIF motion
  sensitivity; standalone cameras keep their own web port; a camera says which
  PTZ controls it offers.
- **VoIP:** Grandstream phones' accounts 2 to 6.
- **Management:** site groups; an administrator can reset a user's MFA; bulk
  operations say how each device went; paused automation rules show as
  paused, and the rule form edits targets and adds actions.

### Security updates

- **Go 1.27.5** for every Go component, from 1.27.4 (net/http, mime/multipart
  and encoding/json advisories), and **github.com/pkg/sftp 1.13.13** in the
  Tailscale and NetBird clients.
- Image findings with no upstream fix were reviewed: 30 FFmpeg 9.1
  advisories published in December (26 are in filters FreeSDN's FFmpeg build
  does not contain; the other four are not reachable as FreeSDN runs FFmpeg),
  and dpkg, Kerberos KDC and SQLite findings in the database images, which
  nothing there reaches.

### Fixed

About 1,500 fixes since 26.12.0, across every adapter, staged changes,
read-only mode, alerts, notifications, backups, VPN, automation, the agent
and the web interface. Among them: a staged change waits for an older change
to the same object; an edit made from a row that changed since is refused
instead of overwriting the newer value; a rollback removes only what the
change created; an anomaly alert rule judges a device against its own
history once it has enough of it; a controller saved by a name that does not
resolve is refused; and a notification provider left without an organization
when its organization was deleted is marked for a super administrator to
confirm or remove.

## [26.12.0] - 2026-12-04 - Security maintenance

A security maintenance release: firewall rules written from a gateway page
keep the limits you set, and the page pauses the other writes that could
lose one until they are verified; FFmpeg 9.1 for cameras, fixed libraries in
the NetBird client, the Caddy web edge and rclone, and a fresh review of every
image finding that has no fix yet. No new features and no database
migrations. Every installation should upgrade.

### Security

- **Gateway page: rules and port forwards keep the limits you set.** The Push
  rule dialog sent the source and destination addresses and the destination
  port under names the API does not use, and the API dropped them: a rule
  pushed from a gateway page reached the firewall for any source address, any
  destination address and any destination port. The dialogs now send the
  API's names, and every gateway write (rules, aliases, port forwards, source
  NAT, DNS overrides, DHCP static mappings, WireGuard, OpenVPN, static routes,
  IDS settings and traffic shaper) refuses a field it does not know instead of
  dropping it. Rules pushed to MikroTik keep their source port and interface.
  A rule pushed to OPNsense as disabled is created disabled (it went live).
  Editing a rule changes only what the edit names: the rest stays as it is on
  the firewall (a disabled rule went live, and the direction, the address
  family and any field left out went back to a new rule's defaults).
- **Gateway page: creating and editing other objects is paused.** Except for
  firewall rules, the gateway page sends aliases, port forwards, source NAT,
  DNS overrides, DHCP static mappings, WireGuard, OpenVPN, static routes, IDS
  settings and traffic shaper objects in FreeSDN's own field names, which a
  firewall does not always read: an object could be written without a limit
  you set. Creating and editing them from the gateway page is paused until
  each is translated for its firewall and verified on a real one; make those
  changes on the firewall itself. Deleting them, firewall rules, and actions
  such as backups and firmware still work. Creating, editing and deleting
  anything on an OpenWrt gateway from the gateway page is paused for the
  same reason (actions such as a reboot still work). On the OpenWrt tab,
  creating still works: a port forward keeps its source network and ports,
  a rule or forward staged as disabled stays disabled, and a field OpenWrt
  would not read is refused instead of dropped. Editing or deleting an
  unnamed entry there (rules, port forwards, source NAT, static leases, DNS
  entries) is paused with nothing written: OpenWrt numbers unnamed entries
  by position, so an entry added or removed since it was chosen could make
  FreeSDN change another one. Make those changes in LuCI; entries with a
  name still work.
- **Staged firewall changes keep their order and state.** Reordering
  MikroTik filter rules could apply a different order than the one shown
  (a pass rule could move above the block meant to stop it), and a stale or
  partial order put rules the operator never saw above the rest: reordering
  from FreeSDN is paused until it is verified on a real router; reorder on
  the router itself. A MikroTik rule toggled off with the text "false" was
  switched on; the toggle now takes only true or false. An OPNsense rule or
  WireGuard entry staged with a field OPNsense does not have (`disabled`,
  or FreeSDN's own names such as `source_address`) is refused: OPNsense
  ignored it, so the rule went live or lost its restriction. An OpenWrt port
  forward edit writes its new inside zone instead of dropping it. A gateway
  rule edit that clears an address or port with null clears it on
  OPNsense. MikroTik matches (an address, a port, or the protocol set back
  to any) cannot be cleared from FreeSDN yet: such an edit applied while
  the router kept the old value (a block rule stayed narrower than asked),
  and is now refused with nothing written while the rule still holds the
  value; clear it on the router itself.
- **pfSense rule changes are paused.** pfSense numbers rules by their
  position in the list, and every rule added or removed moves the ones
  after it: deleting several rules at once could remove rules you did not
  select, and an edit, toggle or delete chosen on the page, or staged
  earlier, could reach a different rule than the one shown. Changing,
  switching and deleting pfSense rules from FreeSDN (gateway page, bulk
  actions and staged changes) is paused, with nothing written, until
  FreeSDN addresses rules by something that does not move; make those
  changes on the firewall. Creating a pfSense rule still works.
- **Older write paths that could undo a restriction.** Pending Changes
  "Apply all" applied the newest change first, so an older edit of the same
  rule could undo a newer one; it now applies them in the order they were
  staged. The automated "Block a source IP" response staged a rule without
  an action, which OPNsense creates as pass; it now always stages a block
  or a reject, and needs the address, and an OPNsense rule staged without
  an action (as older versions staged that response) is refused instead of
  created as pass. Editing a MikroTik rule from its tab sent every field
  shown, which could undo a change made on the router since; it now sends
  only what changed, clearing a match there is refused until FreeSDN can
  clear it, and an edit staged by an older version, or sent from a page
  loaded before the upgrade, is refused with nothing written (reload the
  page and make the edit again). API clients editing MikroTik rules send
  only the fields to change, with `"_edit_format": "changed_fields"` in
  the payload.
- **VLAN distribution rollback is paused.** Rollback on the Distributions
  tab removed the VLAN by its number and name, not what the distribution
  created: it could remove a VLAN that was there before (or other VLANs on
  the same MikroTik bridge entry), reach a device swapped in since, or run
  for a distribution that had failed. Rolling back is paused with nothing
  removed; remove the VLAN on the devices themselves. Retry is offered only
  for a failed distribution: retrying a failed removal distributed the VLAN
  again. Turning DHCP off on an OPNsense limb for a VLAN removes only the
  scope FreeSDN made for that VLAN (for VLAN 10 it could remove VLAN 100's).
  When "Distribute VLAN" stops at a controller that refuses, the VLANs
  already applied on the other controllers are left in place and reported,
  as the 26.11.1 notes said: they were deleted again, which could remove a
  VLAN (or a MikroTik bridge entry) the controller already had. Deleting a
  VLAN from a MikroTik removes a bridge VLAN entry only when it carries that
  VLAN alone (an entry shared with other VLANs, or several entries: refused,
  nothing deleted), and creating a VLAN on OpenWrt leaves an interface
  `vlan<id>` the router already has as it is. Deleting a VLAN on the VLAN
  page now removes only FreeSDN's record, and the page says so: the delete
  reached the controller by the VLAN's number, which could remove a VLAN the
  controller already had (a refused or "already exists" create still saved a
  record) or one made there later; remove the VLAN on its controller. An
  edit reaches the controller only when FreeSDN knows the VLAN there is the
  record's own (the controller confirmed FreeSDN's create, or a controller
  sync imported it). Creating a VLAN on OpenWrt failed on a real router (the
  router answered "not found": the call changed only an interface that
  already existed); it now adds the interface, checked on an OpenWrt router.
  MikroTik, pfSense and OPNsense VLAN deletes refuse, with nothing deleted, a
  number found on several entries or parent interfaces and a VLAN list the
  device did not return.
- **FFmpeg 9.1 for cameras.** 46 advisories published against FFmpeg 9.0.2
  are fixed only in 9.1. The backend and go2rtc images now build FFmpeg 9.1
  with the same reduced set of components as 26.11.2, plus one video filter
  (alphamerge) that FFmpeg 9.1's command-line tool always includes; FreeSDN's
  camera commands never ask for it. Every fix 26.11.2
  backported onto 9.0.2 is part of 9.1, so FreeSDN no longer carries its own
  copies of them.
- **NetBird client: pion/dtls 3.1.14.** Five advisories were published on 2
  and 3 December against pion/dtls, the DTLS library NetBird's connection
  code uses, among them a critical client authentication bypass
  (GHSA-hhpj-h56m-9f2p). The NetBird client FreeSDN builds now uses 3.1.14.
  The older DTLS v2 code, which has no fixed release, is not in the NetBird
  client FreeSDN ships, and the build now fails if it ever is.
- **Caddy web edge and rclone: OpenTelemetry 1.47.** Fixes GO-2026-6975
  (memory use when parsing W3C baggage headers) and GO-2026-6974 (attribute
  length limits), which the Caddy build could reach through its tracing
  support. rclone, which moves backups to remote storage, gets the same
  update.
- **Web interface build tools** (minimatch, cross-spawn, ws, glob) are
  updated to releases without known advisories. They run only while the web
  interface is built; the installed web edge serves static files.
- **Prometheus web interface: react-router 7.18.5.** Two high-severity
  react-router advisories (GHSA-2rq8-3rm6-2w8f, GHSA-qhgm-jj2j-75wj) are
  fixed in the interface FreeSDN builds into its Prometheus image, and its
  build tools get cross-spawn 7.1.2, glob 14.0.7 and minimatch 11.0.10, as
  the main web interface does.
- **Findings without a fix, reviewed again.** PostgreSQL and LogDB: two
  OpenSSL advisories (CVE-2026-107494, CVE-2026-124709, denial of service in
  OpenSSL's QUIC code) have no Debian 13 fix yet, and nothing FreeSDN runs
  in those containers uses QUIC. FFmpeg 9.1: one low-severity advisory
  (CVE-2026-137076) has no fix yet; each camera stream runs in its own FFmpeg
  process, so leftover picture data can only come from earlier frames of the
  same camera. Every other accepted finding was checked
  again against the rebuilt images and comes back for review by the end of
  January. 15 accepted findings were dropped because Debian fixed them
  (Kerberos) or no longer lists Debian 13 as affected (libxml2).

### Upgrading

If you pushed firewall rules from a gateway page, or wrote rules or port
forwards through FreeSDN's gateway API, review them on the firewall after
upgrading: rules from the page were created for any source address,
destination address and destination port, MikroTik rules for any source port
and interface, OPNsense rules asked for as disabled went live, edited rules
could lose their state, direction or address family, MikroTik filter rules
reordered from FreeSDN could land in a different order, and OpenWrt port
forwards matched any source (see Security). If you staged MikroTik toggles or
OPNsense rules and WireGuard entries through the API, or cleared a MikroTik
rule's address, port or protocol or a pfSense rule's port from a gateway
page, check those too, and the rules left after deleting several pfSense
rules at once. Rules created on the firewall itself are not affected.

Apply or discard your Pending Changes before upgrading, and reload any
FreeSDN page left open across the upgrade. After the upgrade, a MikroTik rule
edit staged by an older version and an OPNsense rule staged without an action
are refused when applied, with nothing written: discard them and stage them
again. Scripts that edit MikroTik rules through the API must send only the
fields to change, with `"_edit_format": "changed_fields"` in the payload.

Creating or editing aliases, port forwards, NAT, DNS, DHCP, VPN, route, IDS
and shaper objects from the gateway page now returns "paused", and so do
editing, switching and deleting pfSense rules (gateway page, bulk actions and
staged changes), every create, edit or delete on an OpenWrt gateway from that
page, editing or deleting an unnamed entry on the OpenWrt tab, and reordering
on the MikroTik tab; make those changes on the firewall itself (LuCI for
OpenWrt).

Deleting a VLAN on the VLAN page now removes only FreeSDN's record (the page
says so); remove the VLAN on its controller too if it is no longer wanted.

No migrations. Rebuild and recreate every image the way 26.11.3 describes:
`install.sh` with your tier and topology flags (never `--domain`, `--email`
or `--no-start`), or `docker compose build` and `up -d` with every `-f`
file, env file and profile you use (keep `--scale edge=0` with nginx).
FFmpeg changes in the backend and go2rtc images, so rebuilding only the web
server is not enough.

The Kerberos fixes come from Debian packages, and a normal rebuild can reuse
the PostgreSQL and LogDB images' cached package layer. First rebuild those two
without the cache, with the same `-f` files and env file you use:
`docker compose build --pull --no-cache postgres logdb`. Then run
`install.sh` or `docker compose build` and `up -d` as above.

## [26.11.3] - 2026-11-20 - Security release

A security release. It fixes the four known issues 26.11.2 listed (first-run
setup, Lite on plain HTTP, phone provisioning trusted to the site network,
watermarked export) and the problems a code review of the areas around them
found. Every installation should upgrade.

### Upgrading

Two database migrations run when the API starts. Rebuild and recreate every
image the way 26.11.2 describes: `install.sh` with your tier and topology
flags (never `--domain`, `--email` or `--no-start`), or `docker compose build`
and `up -d` with every `-f` file, env file and profile you use (keep
`--scale edge=0` with nginx).

- **Lite installed before 26.11.3** keeps plain HTTP on its old ports;
  `install.sh` names the three settings that switch it to HTTPS.
- **VoIP zero-touch provisioning** is now a per-site switch. A site that has
  subnets and phones keeps it on after the upgrade; a new site starts with it
  off. Turn it on or off on any phone's **Provisioning** tab (it applies to the
  phone's site). Where it is on, a phone fetches its configuration from the
  site network without a signed URL only once in the 15 minutes after
  **Provision**, and only from the address FreeSDN has recorded for it. A
  phone that used to pick up changes on its own periodic check now needs a
  Provision after each change. For a new phone, power it on, run a discovery
  scan so FreeSDN records its address, press Provision, and let it reboot.
- **Signed provisioning URLs** now carry an expiry and work for at most 24
  hours. A signed URL made before 26.11.3 no longer works.
- **People with a read-only grant on a site** can no longer change anything
  there in the VoIP module (see Security), and see what a Viewer sees.
- **Changing a PBX's address, port or type** now needs its credentials entered
  again; every other saved credential of that PBX is forgotten.
- **A discovery scan without a network** now scans the site's first declared
  subnet instead of 192.168.1.0/24, and is refused on a site with none.
- **A device, sign-in provider or backup target entered as `localhost`**, or
  as a name that resolves to a loopback, link-local or cloud-metadata
  address, is refused: enter its network address. With the userspace
  Tailscale proxy, use an address, a MagicDNS name, or a name FreeSDN's
  server can resolve. A local AI model server (Ollama) on loopback keeps
  working.
- **Site grants:** deleting a phone or a PBX needs an admin grant on its
  site, and a read-only grant can no longer place footage on hold or move a
  camera.

### Security

- **First-run setup needs a one-time setup code.** Until the first
  administrator existed, the first client to complete the setup form on a
  fresh installation became that administrator. Until the first administrator
  exists, every setup step that changes the installation now needs a code:
  `install.sh` prints it with the URL, and `docker compose --env-file
  .env.<tier> exec api python -m app.setup.setup_code` shows it (the API log
  names that command, never the code). The wizard asks for it on its first
  screen. The code stops working once the first administrator exists; the
  remaining setup steps then need that administrator's login. Installations
  that are already set up are not affected.
- **Lite starts on HTTPS.** A new Lite installation served the web interface
  over plain HTTP on port 8080, where a login password can be read on the
  network. It now serves HTTPS on port 443 with Caddy's internal CA (the
  browser warns until you trust it), like a new Pro or Max installation
  without `--domain`. That `localhost` site answers only requests addressed to
  `localhost`, which in practice means a browser on the host itself: to use
  FreeSDN from other machines, install with `--domain` and the name or IP
  address they will use (for example `./install.sh --domain 192.168.1.50`). An
  existing Lite installation keeps its ports and its plain HTTP; `install.sh`
  now warns about it and names the three settings that switch it:
  `CADDY_SITE_ADDRESS=localhost` (or your domain), `EDGE_HTTP_PORT=80` and
  `EDGE_HTTPS_PORT=443`. If those ports are taken on the host, keep other
  ports and open `https://<host>:<EDGE_HTTPS_PORT>` directly; plain HTTP
  redirects to port 443.
- **A phone's configuration is served to the site network only where you
  allow it, once, to the phone's recorded address, after you press
  Provision.** Any device on a site subnet that knew a phone's MAC address
  could fetch that phone's configuration, SIP password included, because a
  factory phone has no way to prove who it is. Zero-touch provisioning is now
  a per-site switch, off for new sites (see Upgrading), changed only by
  someone who may manage phones with write access to the site, and recorded in
  the audit log in the same transaction. Where it is on, an unsigned fetch is
  served only in the 15 minutes after **Provision** (on the phone's page, or
  the fleet bulk action), only once (the first fetch closes the window), only
  from the site subnet, and only from the address FreeSDN has recorded for the
  phone: a phone with no recorded address is not served. Every configuration
  served without a signature is logged at warning level with the address it
  went to. The single-phone action also asks the phone to reboot, so it
  fetches the new config within that time; when the phone does not accept the
  reboot, Provision says so, and you power-cycle it. After a bulk provision,
  reboot the phones within 15 minutes. At any other time an unsigned fetch
  gets the same "no config" answer as an unknown MAC, and the phone keeps the
  config it has. A signed URL is checked first and works at any time until it
  expires (at most 24 hours).
- **Only those who may change a site's phones see their passwords.** The
  config preview, the configuration templates, each phone's own settings, and
  FreePBX extension details and staged extension changes showed the phone
  admin password, SIP and voicemail passwords and any password set as a
  P-value to the Viewer role and to read-only site grants. The config preview
  now needs permission to manage phones and write access to the phone's site
  and its template's site. In templates and phone settings, anyone without
  both (permission to manage phones, and write access to that site) sees
  `********` for every P-value, every password field and every server address
  with a login in it; someone with both sees `********` for the known
  passwords. They also no longer see a phone's config checksum, its window's
  closing time or its last-provisioned time, nor a firmware download address
  with a login in it. FreeSDN's shared redaction of device, controller and
  staged-change data now also hides any field whose name ends in `password`,
  `passwd` or `secret`, shown there as `***` (yes/no flags stay visible).
  Saving a template that still shows a placeholder keeps the stored value, and
  a template or phone created from one stores nothing in its place. API keys,
  passphrases, tokens and PINs are treated as passwords too (a voicemail PIN
  no longer stays readable in a staged extension change). Error messages from
  FreePBX no longer include the PBX's response body, and a message from the
  PBX itself is hidden when it contains a credential FreeSDN sent or looks
  like it holds one. With the optional nginx edge, phone provisioning
  requests are not written to its access log, where a signed URL would be
  readable.
- **A read-only site grant can no longer change anything in the VoIP
  module.** Someone whose access to a site is read-only could still create,
  onboard, change, move, reboot, factory-reset, decommission or delete a phone
  there, push SIP settings to it, save its web credentials, link it to
  extensions, put it in maintenance, run a connection test that saves to it,
  edit or delete the site's templates, start a discovery scan that adds
  phones, give a phone a template from a site they may only read, open a
  provisioning window, add, edit, delete, connect or re-sync the site's PBX,
  place, hang up, transfer and queue calls on it, change its voicemail,
  register firmware for the site, and cancel or delete its discovery scans.
  Each of these now needs write access to the site (and to the template's
  site), checked before anything is written or handed to a background worker.
  Deleting a phone or a PBX needs an admin grant on its site; a write grant no
  longer can.
- **A PBX's saved credentials stay with the address they were entered for.**
  Changing a PBX's address, port or type kept its saved credentials, so the
  next connection sent them to the new address. It now needs the credentials
  entered again, and every saved credential not entered with the change is
  forgotten. Creating or editing a PBX no longer returns its stored, encrypted
  credentials, and a stored encrypted value is refused where a credential is
  entered (sending one back used to make FreeSDN decrypt it for the new
  address). A PBX sync that was running while its address or credentials
  changed no longer writes the old credentials back when it finishes, and a
  phone login tested at a new address is saved only when the device there
  reported the MAC address FreeSDN has recorded for the phone, and the login
  and the new address are saved together or not at all.
- **Passwords stay out of messages and logs.** A FreePBX, Asterisk or
  Grandstream message that repeats a password FreeSDN sent under a
  recognized name (an extension password, a voicemail PIN) is hidden from
  errors and logs. A failed sign-in with an OIDC provider reports only a
  standard OAuth error code, never the provider's reply (which could repeat
  the client secret). A connection test hides the
  credentials in the configuration a phone reports, and a SIP registrar
  address with a login in it is hidden in phone responses. nginx no longer
  writes a phone's signed provisioning link to its access log when the phone
  starts on plain HTTP, nor in the HA load balancer.
- **FreeSDN checks the address it actually connects to.** Every adapter
  refuses a host that is, or resolves to, a loopback, link-local or
  cloud-metadata address, in any form (`localhost`, `[::ffff:127.0.0.1]`).
  A host entered as anything but a name or an address (`x@127.0.0.1`) is
  refused. FreeSDN's outbound connections (devices, sign-in providers, backup
  targets, downloads, the FreePBX AMI and TrueNAS connections) check that
  again for the address each direct connection, redirects included,
  really goes to, so a name that resolves somewhere else by then (DNS
  rebinding) is refused;
  the name is still used for TLS, cookies and the Host header. Through the
  userspace Tailscale proxy, FreeSDN asks for the checked address (a MagicDNS
  name goes by name), and HTTP(S)_PROXY settings are honored. A local AI
  provider (Ollama on the same host) may use loopback, never a link-local or
  cloud-metadata address; private, Docker and Tailscale addresses are
  unaffected. Redirects from FreePBX (REST and ARI), Grandstream and discovery
  must stay on the same scheme, host and port (HTTP to HTTPS on the same host
  is allowed).
- **Discovery no longer changes a phone it was not asked about.** A scan took
  whatever device answered with a phone's MAC address as that phone's new
  address, where FreeSDN then sends its SIP settings and reboots it, and it
  matched phones on other sites. A scan now changes only phones on its own
  site (a phone found on another site is left alone and not onboarded), and a
  phone's recorded address is kept whatever its state: a new address is noted
  as pending until a connection test at that address, run by someone with
  write access to the site, logs in to the phone, saves the credentials it
  used, and finds the same MAC. A connection test records what a device says
  about itself (model, firmware, MAC) only after it accepted the login, and a
  MAC that differs from the recorded one is noted, not applied. A connection
  test needs an IP address, not a host name; someone limited to some sites
  may scan only networks declared on their site; the discovery probes refuse
  a redirect to another host, which a device could use to point them at an
  internal address; and the Yealink and Grandstream probes send the scan's
  login (for Grandstream also its challenge login, which carries a hash of the
  password) only to a device that identified itself as that brand, not to
  every host that answers.
- **Camera exports and stream links follow the per-camera checks.** A raw
  clip export could name another camera's track on the same recorder,
  evidence downloads and bundles skipped the per-camera export check (bundles
  also skipped the site check), and the stream-link route skipped the
  per-camera live check. Each now applies the same checks as the camera's own
  live view and export (a site administrator keeps access to a camera that has
  no explicit grants, as before). An RTSP stream link never carries a
  recorder's shared login, which would open every camera on that recorder.
  A login stored inside a camera's stream URL is never handed out either; the
  only login an RTSP link carries is the camera's own, and a channel imported
  from a recorder never carries one (its stored login is the recorder's). A
  credential in a stream address's query (`?password=`, `?accessToken=`) is
  dropped from the link and hides the address in camera responses. Evidence
  whose camera was deleted stays downloadable by an organization
  administrator. A read-only site grant can watch and play back
  but no longer put footage on hold, move a camera or start and stop its
  patrol; deleting held evidence needs delete-level access to the site and
  the camera's export grant. A user limited to some sites can no longer
  create, change or revoke camera grants that reach cameras on other sites
  (a group grant only when every camera in the group is in their sites).

### Fixed

- **A moved phone can be tested at its new address from the phone page.** The
  connection test has an optional address field and offers the address
  discovery last saw the phone at; it used to test only the recorded address.
- **Provision works for a phone linked to an extension.** It failed with an
  error for every such phone, so it could not write the phone's config.
- **A phone is never sent another phone's old configuration.** A config file
  left on disk by a deleted phone was served to a new phone with the same MAC
  address until its config was regenerated. FreeSDN now serves a file only
  when it matches the phone's current configuration.
- **Watermarked clip export works.** It started FFmpeg with two timeout
  options FFmpeg 9 refuses (`-stimeout`, renamed `-timeout` in FFmpeg 5, and
  `-rw_timeout`, which the RTSP reader does not have) and drew the watermark
  with a font the image did not have, so every watermarked export came back
  empty. It now uses `-timeout`, and the image installs the font. A
  watermarked download now ends with an error, not an apparently complete
  file, when FFmpeg fails.
- **A legal hold is sealed only when its clip covers the window.** FFmpeg ends
  an export with success when the recorder simply stops sending, for example
  on a dropped connection, so a partial clip could have been hashed and sealed
  as the whole requested window. A hold now measures the video it received,
  leaving out each stretch of more than 3 seconds without a frame, and fails
  with a clear message when that falls short of the window by more than 10%
  (at least 2 seconds, at most 10, never more than half the window). Shorter
  pauses count as video. A hold without a watermark is measured the same way;
  an MPEG-PS export from older recorders, which FreeSDN's FFmpeg does not
  read, is measured from the recorder's clock in the stream, counting the
  time between packets that carry valid, timestamped video. A clip that
  cannot be measured (a truncated or damaged file, for example), a
  measurement that fails or times out, or a clip with no video fails the
  hold. The check
  measures how much video the clip holds; the times it shows come from the
  recorder.
- **An original clip export that goes over the 10 GiB limit ends with an
  error.** It used to stop quietly, so the incomplete file looked complete,
  and a legal hold sealed it.
- **Configuration backups.** A vault backup keeps templates exactly as stored,
  so a restore loses none of their passwords. A configuration backup without
  secrets leaves out the recognized credentials, server addresses with a login
  in them, FreePBX `sippasswd`, and every raw P-value override in templates,
  since a Grandstream password can sit under a P-value FreeSDN does not know.
- **The camera page no longer promises to decrypt Hikvision streams.** It
  asked for a stream encryption key "to decrypt the RTSP stream", but nothing
  uses that key. It now says to turn stream encryption off to view the camera.

## [26.11.2] - 2026-11-18 - nginx and FFmpeg security hotfix

A security hotfix for two components. nginx published fixes on 2026-11-18 for
flaws including "NGINX2Root", an unauthenticated HTTP/2 remote code execution,
which affect the optional nginx web server when it terminates TLS. The
high-availability load balancer is updated too.
The default web edge is Caddy and is not affected. Separately, 114 advisories
were published on 2026-11-09 against FFmpeg 9.0.2, with no FFmpeg release
fixing them. FFmpeg, which every installation uses for cameras, is now built
with only what FreeSDN needs. Every installation should upgrade.

### Security

- **nginx 1.30.7 for the optional nginx web server and the HA load balancer.**
  nginx 1.30.6 is affected by the flaws fixed in 1.30.7, among them
  CVE-2026-123007 and CVE-2026-123633 (HTTP/2, remote code execution) and
  CVE-2026-123634 (resolver). The optional `edge-nginx` service (profile
  `nginx`) enables HTTP/2 when it terminates TLS (`SSL_MODE` `self-signed` or
  `letsencrypt`), and was then exposed to the HTTP/2 flaws; with
  `SSL_MODE=off` behind your own TLS proxy it is not. The resolver flaw also
  needs SSI or mirror subrequests, which no shipped configuration uses.
  The HA load balancer (`ha-lb`) serves plain HTTP/1.1 on a loopback port
  without a resolver; it is updated for the version alone. No configuration
  enables HTTP/3 or the mail proxy. The dependency audit (pip-audit and npm
  audit) found no other open advisories.
- **FFmpeg is built with only what FreeSDN uses.** 114 advisories were
  published on 2026-11-09 against FFmpeg 9.0.2, still the newest release, and
  no release fixes them yet. A camera's RTSP stream picks its codecs, so with
  the full build a hostile or compromised camera could reach almost any FFmpeg
  decoder, including five of these memory-corruption flaws. The backend and
  go2rtc images now compile only the camera codecs (H.264, H.265, MJPEG,
  MPEG-4, H.263, MPEG-1/2 and AV1 video; G.711, G.722, G.723.1, G.726, G.729, AMR,
  L16, L24, AAC, AC-3, MPEG audio and Opus), FreeSDN's outputs (snapshots,
  HLS, clip export, probing) and go2rtc's common transcodes. The build fails if
  configure enables anything else. Of the 114, 105 are not in the
  build and 4 are in it but cannot be reached. The other 5 are fixed by
  unmodified backports of upstream commits (G.726, EXIF, HEVC parameter sets,
  film grain, AAC remuxing). One more upstream fix stops FFmpeg crashing on
  MPEG-TS in its demuxer thread. ffplay, hardware acceleration and capture
  devices are no longer built, so the images are smaller.

### Upgrading

No migrations. Every image must be rebuilt: the new FFmpeg is in the backend
and go2rtc images, so rebuilding only the web server is not enough.

1. **Before building.** With the HA overlay, if your env file or shell sets
   `HA_NGINX_VERSION`, change it to `1.30.7-alpine` or remove it; otherwise the
   old load balancer image is used.
2. **Rebuild and recreate, exactly the way you normally run FreeSDN.**
   - If you run FreeSDN with `install.sh` alone, re-run it from the
     `v26.11.2` checkout with your tier and your setup's current topology
     flags (`--ha` for an HA install, `--dev` for a development one), for
     example `./install.sh --tier max --ha`. Leave out `--domain`, `--email`
     and `--no-start`: without them the installer keeps the settings saved in
     your env file.
   - If you add anything on the command line (overlay files such as
     `docker-compose.ha.yml` or `docker-compose.vpn.yml`, or `--profile`
     flags), `install.sh` does not know about it. Run `docker compose build`
     and then `docker compose up -d` yourself, both with your usual
     `--env-file`, every `-f` file and every profile you run. A `--profile`
     flag replaces `COMPOSE_PROFILES` from the env file, so list them all
     (for example `--profile nginx --profile cameras`).
   - With the optional nginx web server (profile `nginx`), whose configuration
     is built into its image, add `--scale edge=0` to `up -d` to keep Caddy
     stopped, and do not re-run `install.sh`: it starts the default Caddy
     edge too, on the same ports.
3. **Check every container of your deployment.** This names any running
   container that still has the old FFmpeg, and any it could not check (for
   example one that is restarting); it prints nothing when all are updated:

   ```sh
   p=freesdn-max   # your COMPOSE_PROJECT_NAME (freesdn-lite, freesdn-pro, ...)
   for c in $(docker ps --filter "label=com.docker.compose.project=$p" --format '{{.Names}}'); do
     if ! b=$(docker exec "$c" ffmpeg -hide_banner -buildconf 2>&1); then
       case "$b" in *"executable file not found"*) continue ;; esac
       echo "not checked: $c"; continue
     fi
     case "$b" in *--disable-everything*) ;; *) echo "old FFmpeg: $c" ;; esac
   done
   ```

   For a container it names, rebuild and recreate it with the files and
   profiles you missed.

### Fixed

- **Cameras behind a Hikvision NVR now show whether they are online.** The health
  poll asked each recorder for every camera's stream details, and a recorder
  that refuses them (HTTP 403, common when its account may not read stream
  parameters) made the poll drop the camera, online or not. It also never
  updated a camera's status or last seen, nor the recorder's, so every camera
  kept the status it had when it was added and a camera going dark went
  unnoticed. The poll now takes online and offline from the recorder's channel
  list on every run, keeps each camera's and recorder's status and last seen
  current, and publishes `camera.status.offline` when a camera goes dark and
  `camera.status.online` when it comes back from offline or error. When the
  channel list is unavailable, the stream
  details are kept as before and the status is left unchanged. Cameras and
  recorders in maintenance keep that status, and a failed poll leaves the
  recorder's status as it was. A refused stream-details request is logged as a
  warning once per recorder and error in each worker process, then at debug
  level.

### Known issues

- Cameras with Hikvision stream encryption turned on (the Hik-Connect "video
  encryption" option) send video that only software holding the camera's
  encryption key can decode, so
  FreeSDN's transcoded HLS and recorded-frame snapshots fail for them. Live
  snapshots still work, and original clips still download, though playing one
  may need the key. Turn the option off
  to use these features with FreeSDN.
- Watermarked clip export does not work, as in earlier releases: it returns
  nothing, and a legal hold that asks for a watermark fails. Use the original
  export. A fix that also checks that the clip covers the requested window is
  planned for 26.11.3.
- Until the first administrator is created, the first client to complete the
  setup form becomes that administrator. Finish setup right after installing,
  and do not expose a fresh installation to an untrusted network. A one-time
  setup code is planned for 26.11.3.
- Lite serves the web interface over plain HTTP by default, so a login
  password can be read on the local network. Put Lite behind HTTPS (a reverse
  proxy) until 26.11.3 turns HTTPS on by default.
- When VoIP provisioning trusts a site subnet, any device on that subnet that
  knows a phone's MAC address can fetch that phone's configuration, including
  its SIP password. Limit the trusted subnet to the phone VLAN until 26.11.3.
- go2rtc streams you added to its configuration yourself with an `ffmpeg:`
  source were checked for an RTSP camera in a codec this build decodes, with
  H.264, MJPEG, AAC, Opus or G.711 output, and go2rtc's JPEG snapshot. Options
  that need other FFmpeg components (for example H.265 output, the `fps`
  filter, HLS input, device inputs, hardware encoding) fail. FreeSDN's own camera
  streams do not use go2rtc's FFmpeg.
- The 26.11.1 known issues still apply.

## [26.11.1] - 2026-11-15 - Safety and reliability

A release of fixes found by running FreeSDN against a real multi-site fleet
(Omada, Proxmox, OPNsense, TrueNAS, Hikvision recorders and Grandstream phones)
and by a broad review of the code, including two independent full audits.
Several affect every current install, so we recommend upgrading:

- Read-only mode could be bypassed, by callers that always asked to force a
  change and by edge-agent tasks.
- The configuration backup viewer showed VPN password files and other
  secrets from OpenWrt backup archives.
- Users of a deleted organization kept their access.
- Webhooks never delivered a real event.
- Omada controllers were logged into about 1,500 extra times a day, and
  FreeSDN polled struggling devices harder instead of backing off.
- The site-to-site tunnel health chart failed on every installation.

Read **Upgrading** before you start: the containers must be recreated, four
database migrations run, and a few operator steps apply.

### Security

- **OpenVPN configs are now checked against an allowlist.** With the optional
  VPN container (`docker-compose.vpn.yml`), FreeSDN runs OpenVPN as root using
  a config supplied by a user with VPN write permission. That config was
  checked against a list of dangerous directives. A review found the list could
  be worked around (through `setenv opt`, a quoted directive name, or a
  `<connection>` block), which would let such a user run commands in that
  container. Now every directive must be on a list of standard client
  directives, checked when the config is saved, when it is imported, and again
  inside the container just before OpenVPN starts. Installs without the VPN
  container were not affected.

  **Upgrading:** a saved OpenVPN config that uses a directive outside the list
  is refused the next time it connects, and the error names the directive.
  Configs exported by pfSense, OPNsense, OpenVPN Access Server and common VPN
  providers pass unchanged; scripts (`up`, `down`, `script-security`) and file
  paths for keys or credentials were already refused and still are.
- **The phone connection test no longer returns the SIP account password.** The
  VoIP phone connection test (for a saved phone or an ad-hoc address) logged
  into the phone, read its configuration and returned every value it read,
  including P34, the SIP account's authentication password, in clear text. That
  put the password in the browser, in HAR captures and in any proxy that
  records responses. The test no longer asks for it, and any password value a
  phone returns anyway (admin, user, SIP and XML-config passwords) is dropped
  before the result is sent. Reached by users with `voip.manage_phones`.
- **A camera or NVR host must be a plain hostname or IP address.** The check
  that keeps camera and NVR hosts off internal and metadata addresses passed
  any value it could not resolve. A host carrying URL syntax (a port, path,
  user info or fragment) never resolves, so it passed, and once placed into the
  RTSP or HTTP URL it pointed the request somewhere the check had not looked. A
  bracketed IPv6 address got past the loopback block the same way. A name that
  is not an IP address must now look like a DNS name, and a bracketed address
  is checked as the address inside. Reached by users with `cameras.manage` or
  `cameras.nvr` when creating, importing, testing or editing a camera or NVR.
  Real hostnames and addresses work as before.
- **Email password reset can no longer give an SSO-only account a local
  password.** An account created by single sign-on has no local password and
  can sign in only through its identity provider. The reset endpoints did not
  check for that, so anyone who controlled the account's mailbox could set a
  local password and from then on sign in without the identity provider's MFA
  or conditional access, even after the provider disabled the user. No reset
  link is issued for such an account (the response looks the same as for an
  unknown address), and a link issued earlier is refused. Local accounts reset
  as before.
- **Local backup storage stays inside the backup directory.** A local or NFS
  storage location used whatever path an organization admin typed, so every
  backup and connection test could write files into any directory the
  application can write, including its own code and the VPN container's
  configuration. The path must now resolve, after symlinks and `..`, inside
  `/data/backups` or inside a directory listed in the new
  `BACKUP_LOCAL_EXTRA_ROOTS` setting, which only the server's environment can
  set. See Upgrading for locations created before this change.
- **Configuring camera PTZ and two-way audio needs its own permission.**
  `cameras.ptz`, which the operator role holds, also allowed saving,
  overwriting and deleting presets and patrol tours, changing auto-tracking,
  and starting two-way audio into the monitored space. Those six actions now
  need the new `cameras.manage_ptz` permission. Site admins, org admins and
  admins have it through their `cameras.*` grant; operators do not. Moving a
  camera, going to a preset and running or stopping a patrol stay on
  `cameras.ptz`.
- **Tornado 6.6.1**, from 6.6. Tornado is the web server under Flower, the
  internal task monitor in the pro and max tiers. Upstream marks 6.6.1 a
  security release: quadratic percent-decoding of URL data (a denial of
  service), more open redirects in `RedirectHandler` and the
  `@addslash`/`@removeslash` decorators, a hang and leak on a redirect to a
  non-HTTP scheme, and NTFS alternate data streams served on Windows. None has
  an advisory ID yet, so no scanner reports 6.6.
- **NetBird client 0.82.1**, from 0.82.0, adopted after the 72-hour waiting
  period. The fixes that reach the client FreeSDN builds include peer rules in
  nftables that now match protocols behind IPv6 extension headers, a userspace
  firewall that treats `0.0.0.0` and `::` as local and drops forwarded traffic
  that would leave through the interface it arrived on, and removal of a peer
  that left the network map while its connection was idle. None has an advisory
  ID yet. No other dependency version changes, and FreeSDN's patches apply
  unchanged. Like 0.82.0, this version has not yet been tested against a live
  NetBird network.
- **Release and check builds install reviewed package versions.** The
  agent release build upgraded pip to whatever PyPI offered before it checked
  any hash, and the dependency audit installed `pip-audit` and its dependencies
  unpinned, both without the 72-hour waiting period. The release build now uses
  the pip that ships with its pinned Python, and the audit installs `pip-audit`
  at the versions in the lock file. The frontend image's development stage now
  installs the lock file with `npm ci` like every other install path, and the
  redis exporter's Go build is now watched for advisories like the other Go
  builds. Not yet covered: the build tool itself (Poetry's own dependencies in
  the backend image build and in CI) is pinned by version but not hash-locked.

- **Camera and NVR background checks no longer contact an address the
  camera pages would refuse.** The pages check that a camera or NVR host is a
  plain hostname or IP on a reachable network, but the background tasks
  (snapshot, health poll, alert ingest, evidence archive, NVR sync) sent the
  stored host its login without that check, so a host stored before the check
  existed, or written another way, was used as is. They now apply the same
  check, so an NVR stored with a public address is no longer polled.
- **Gateway settings reach the adapter only through a per-vendor list.** A
  gateway's saved settings were passed whole into the adapter, so an
  organization admin could set connection options the form never offers,
  such as switching off certificate checks. Each vendor now accepts only the
  options its adapter reads, with checked values; anything else is dropped
  and logged by name.
- **The edge agent's HTTP proxy is locked down before anything uses it.** It
  reaches only hosts on an explicit list (none by default), refuses loopback,
  link-local and cloud metadata addresses given as addresses (a host name is
  resolved by the agent, which this release does not check), carries none of
  FreeSDN's own credentials, and checks the caller's site access. No feature
  calls it yet.

- **Users of a deleted or deactivated organization are signed out.** Deleting
  or deactivating an organization only marked it: its users kept their
  sessions, refresh tokens, API keys and live connections, and could still
  sign in by password, SSO or LDAP. They are now refused everywhere a session
  is established, with the same answer as a wrong password, and their sessions
  are revoked at once. The organization's edge agents, Fabric Connections,
  SLA report schedules and queued bulk jobs stop as well. Super admins keep
  their access, the organization holding the last active super admin cannot
  be deleted, and only a super admin can deactivate or reactivate an
  organization.
- **Live camera video checks that the viewer is still signed in.** The live
  relay checked only the token's signature, so a signed-out or disabled user
  could open a feed, and an open feed never closed. It now checks when the
  feed opens and every five minutes while it runs.

- **The configuration backup viewer shows only configuration files.** An
  OpenWrt backup is a whole archive, and every text file in it was shown with
  only configuration-style secrets masked, so a VPN password file or PPP
  secrets in the archive could be read by anyone allowed to view backups. The
  viewer now shows only the configuration files (`etc/config/*`), read the
  way OpenWrt reads them (multi-line values, several settings on one line,
  short keywords), with comments left out; every other file, and any file it
  cannot read with confidence, appears as its name, size and fingerprint.
  In OpenWrt and OPNsense configurations, a value holding a login inside a
  URL, or a credential-like name (password, token, key and the like) before
  an "=" or ":", as written or percent-encoded, is shown only as its
  fingerprint. Downloading the original still needs a
  super admin.
- **The raw Omada call is read-only.** This escape hatch for controller calls
  the pages do not cover checked the FreeSDN site of the controller but not
  the controller-side site in the request, wrote outside the change ledger,
  and returned vendor data unmasked. It now refuses changes (make them on the
  Omada pages), refuses users limited to some sites, and masks secrets in what
  it returns.
- **Cameras and NVRs are contacted at the address that was checked.** The
  address check resolved a camera's hostname, then the connection resolved it
  again, so a name that changed its answer in between could reach an address
  the check would refuse, with the stored credentials. Every connection that
  carries a stored camera or NVR login (Hikvision, ONVIF, UniFi Protect, the
  NVR pages, PTZ, snapshots, and the RTSP addresses built for playback or
  handed to a player) now goes to the checked address; UniFi Protect still
  verifies its certificate against the camera's name. A name that resolves
  only to IPv6 addresses is refused, and the ONVIF snapshot sends its stored
  password on a retry only to a checked address.
- **Edge agents get no device change while read-only mode is on.** A
  confirmed configuration push or device action sent through an edge agent
  skipped the read-only switch. Both are now refused while read-only mode is
  on, and checked again just before sending. Each one leaves only after its
  audit record (who, which agent and task, never the payload) is saved; if
  the record cannot be saved, it is not sent. A task scheduled for later was
  sent straight away; scheduling an agent task for later is now refused,
  because the agent cannot yet receive a task when its time comes. A task
  left waiting for an agent that was offline is re-checked when the agent
  collects it: cancelled, read-only on, the agent no longer approved, or the
  person who asked no longer allowed, and it is not handed out.
- **A read-only site grant can no longer change that site's devices.** A
  user given read access to a site could still change switch ports, VLANs and
  PoE there with a role that allows writes. The change ledger now applies the
  site's access level when a change is staged and again when it is applied,
  and a read-only grant can no longer send tasks to the site's edge agent.
- **WireGuard keys are masked in VPN template and tunnel reads.** Templates
  and tunnels showed vendor-named private and pre-shared keys (`privkey`,
  `psk`, `presharedKey`, `PrivateKey`) to anyone who could view VPNs. They
  now read `***`; public keys and addresses are still shown.
- **Remembered device answers keep no logins.** The last-known copy a page
  shows while a device is busy masked secrets by field name, but a login or
  token inside a URL in a text value was kept as is. Those are now masked,
  and raw device logs and diagnostics are never kept at all.
- **Reactivating an organization signs its members out too**, so sessions
  from before an organization was retired, including under earlier releases,
  never come back.

- **A restarted FreeSDN makes no configuration change until it has read its
  write-safety setting.** A freshly started worker could go by a stale
  "writes allowed" value in Valkey before it had read the read-only switch
  from the database, for example right after an upgrade that had saved
  read-only. Now every process reads the database first; until it has, a
  cached read-only is honoured and a cached read-write allows nothing, and if
  the database cannot be read the process stays read-only. (Live operator
  controls such as camera PTZ are not configuration changes and are not held
  back by this.)

- **Operators can no longer grant camera permissions or read a camera's
  login.** The operator role held the camera-access permission, which manages
  per-camera user grants and hands out a camera's RTSP address with the
  camera's own login inside it, so an operator could give camera rights to
  others (or themselves) and, on cameras with a single admin account, learn
  that account's password. It now belongs to site admins and above. An RTSP
  address is handed out only after its audit record (who, which camera and
  stream, never the address or password) is saved; if the record cannot be
  saved, the address is withheld. Live view, playback and PTZ inside FreeSDN
  are unchanged for operators.
- **A saved camera or NVR login goes only to that device.** A camera's saved
  RTSP address could point anywhere, and FreeSDN added the stored login to it
  when it started playback; the login is now added only when the address is
  the device's own, and the address FreeSDN connects to or hands out then
  names the checked IP address, not the hostname.
  Percent-encoded password parameter names in backed-up configurations are
  decoded before masking.

### Fixed

- **Site-to-site tunnel health history loads again.** The tunnel's health
  chart read its history from the main database, but health checks are kept
  in the LogDB, a separate database on every installed tier, so the chart
  failed on every real installation. It now reads the LogDB, and a test fails
  any new query that reads a LogDB table through the main database.
- **A WireGuard push that is only partly applied is a failure.** When an
  OPNsense gateway created the WireGuard server but refused the peer (or the
  reverse), the push was reported as done and the tunnel was marked active.
  It now fails, saying which part was created.
- **Read-only mode now holds for every adapter.** With `ADAPTER_READ_ONLY=true`,
  Hikvision, ONVIF, MikroTik, OPNsense, pfSense, Proxmox, FreePBX and
  Grandstream still accepted a change when the caller sent `force=true`, and
  several callers always send it: the camera controls, the Proxmox power,
  clone, migrate and delete buttons, and the VLAN distribution engine. So a
  read-only install could still reboot a camera or stop a VM. Now, while
  read-only mode is on, nothing changes a device except an approved apply from
  Pending Changes (which itself refuses while read-only is on). Omada, UniFi
  and OpenWrt already worked this way. Read-write installs, the shipped
  default, behave exactly as before.

  Two kinds of action still work in read-only mode, because they change no
  stored configuration: live operator controls (camera PTZ moves, go-to-preset,
  patrols and two-way audio; FreePBX call originate, hangup, transfer and queue
  member state), and diagnostics that the vendor API runs as POST requests
  (MikroTik and pfSense ping, traceroute and DNS lookup). A refused request that
  carried `force=true` now says that `force` alone does not lift read-only
  mode.

- **Site-to-site tunnels are shown active only after their config reached the
  gateways.** Four paths reported a tunnel active with nothing on either
  gateway. **Enable** set the status directly, **Reprovision** ignored the
  gateway's answer (only OPNsense can receive a tunnel, so every other gateway
  "succeeded"), a gateway whose controller had been removed was skipped and
  counted as done, and the health check promoted a never-pushed tunnel when the
  far gateway answered a ping. OPNsense also answered "configured" for a
  WireGuard tunnel whose template had no server or peer section. Now Enable
  pushes the tunnel if it was never pushed, and a refused push shows the
  gateway's reason in a red message. **Disable** still changes only FreeSDN's
  record, so its confirmation no longer says that traffic stops: the gateways
  keep the tunnel until you tear it down.
- **Device adoption no longer lists steps it did not do.** No adapter can push
  a provisioning profile's full configuration yet, and a firmware upgrade can
  be refused. Both used to appear under the completed steps, so an adoption
  with a profile read as if the profile had been applied. They now appear as
  skipped steps with the reason, and the adoption events use the names the
  Integrations page lists (`adoption.completed`, not
  `adoption.adoption.completed`).
- **Distribute VLAN reports what each controller did.** The toast said
  "distributed successfully" even when every controller refused. It now names
  each controller that refused and why. Only Omada receives the subnet, gateway
  and DHCP settings. Other controllers (MikroTik, OPNsense, OpenWrt) used to be
  passed the whole settings object where they expect a VLAN number; they now
  get a layer-2 VLAN, and the result and the stored record say so.
- **Proxmox writes are labelled as what they are.** The adapter badge said
  "Writes are intentionally disabled", but the Proxmox pages stage and apply VM
  and container power, clone, migrate, snapshot, backup and configuration
  changes whenever read-only mode is off. The badge now says those writes are
  implemented and unit-tested but not yet proven on real hardware.
- **The automation rule editor offers only actions the engine can run.** Nine
  of the fifteen listed actions (the device, network, script and API-call
  actions) have no handler, so a rule using one was refused when saved. The
  list now comes from the engine.
- **The OAuth2 Apps page says the token endpoint is not active.** Apps can be
  registered, but no token can be issued yet; the page now says so and points
  to API keys.
- **Bulk firmware for phones says what it does.** It records a target version
  that firmware compliance reports against; nothing pushes firmware to a phone
  yet. The API answer, the README and the Grandstream docs page called it a
  firmware push or a scheduled upgrade.
- **The FreePBX write note no longer contradicts itself.** The capability badge
  said the FreePBX write transport was stubbed, while the adapter badge said
  extension, ring-group and inbound-route creation had been proven live. Both
  now say the latter; the grade stays experimental until that proof is
  recorded.
- **A reachable phone that is not SIP-registered shows as online.** The health
  check wrote a status the phone pages do not know, so such a phone was counted
  as neither online nor offline. Its SIP registration state is shown
  separately, as before.
- **HTTPS on an IP address works.** Opening `https://<ip>/` failed the TLS
  handshake in every browser, because a client sends no server name for an IP
  and the edge then had no certificate to offer. That covered `127.0.0.1` and
  any install made with `install.sh --domain <ip>`. The edge now answers those
  clients with the site's own certificate. Installs that use a hostname are
  unaffected.
- **Phone health checks reach your phones.** The five-minute check covered only
  phones in the managed state, and nothing moved a phone there: onboarding
  stops at "onboarding". So no phone was ever checked, and status, SIP
  registration and uptime stayed at whatever the discovery scan saw. It now
  checks every phone you have onboarded. It also used the wrong login: it read
  credentials that nothing saves and fell back to the factory default
  `admin`/`admin`. It now uses the credentials you saved for the phone, and
  skips a phone with none instead of guessing.
- **Gateways keep syncing after you add them.** The five-minute gateway sync
  covered only a site's brain gateway, so a firewall added without that role
  was read once, when it was added, and never again, although it showed sync
  enabled every 300 seconds. Its rules, NAT, tunnels, interfaces and DHCP
  leases stayed as they were on day one. Every gateway with sync enabled is
  now read on its own interval. The sync only reads from the gateway. Two
  more faults in the same sync, both found once it ran against a real
  OPNsense: every run ended as failed after doing its work, because it
  recorded itself with field names the sync log does not have; and an
  OPNsense DHCP lease time (`2026/11/12 22:18:13`) was rejected by the
  database, which threw away everything else that run had read. Lease times
  are now read in the formats gateways send, and a section that fails no
  longer takes the others with it.
- **Webhooks and integrations receive real events.** Nothing turned a platform
  event into a webhook delivery, so every webhook, n8n trigger and integration
  received only the deliveries sent with **Test**. Events now reach every
  enabled webhook of the organization they belong to, signed, once per event,
  with the existing retries and dead-letter queue. `device.*` matches every
  device event, and an empty event list matches every event except progress
  updates. Each delivery carries an `X-Webhook-Event-Id` header that stays the
  same across retries and replays and matches the body's `id`, so a receiver
  can drop duplicates; test sends now carry the id too. A receiver that failed
  its last five deliveries within five minutes is paused for a while, and the
  events meant for it are recorded as failed and can be replayed. A database
  hiccup while the API starts no longer leaves webhooks switched off until the
  next restart. Delivering to a host on a private network needs the new
  `WEBHOOK_ALLOWED_HOSTS` setting (see Upgrading).
- **Webhook templates subscribe to events that exist.** Eleven of the event
  names the six templates used are published by nothing (for example
  `device.offline`, `alert.created`, `backup.complete`, `camera.motion`), so a
  webhook made from a template mostly could never fire. The templates now use
  published names (`device.status.changed`, `alert.fired`, `alert.resolved`,
  `camera.alert.*` and others), say which events FreeSDN does not publish
  (failed logins, IP blocks, backup start and completion), and show the real
  delivery body.
- **Read-only mode holds while Valkey is unavailable.** The read-only switch
  set from Settings is stored in Valkey. When it could not be read, the gate
  used the environment default, and the shipped compose file defaults to
  read-write, so a read-only install got device writes back for as long as
  Valkey was down. A failed read now keeps the last value read, and a process
  that has never read it refuses writes until it does.
- **Read-only mode also stops live call placement from Fabric and the AI
  assistant.** Placing a call is neither a read nor a staged change, and the
  PBX call controls deliberately keep working in read-only mode. The Fabric
  "originate call" operation went through that same path, so on a read-only
  install a Connection, the Fabric invoke endpoint or the AI assistant could
  place calls, and the assistant ran it without asking anyone to confirm.
  Fabric operations that act immediately are now refused while read-only mode
  is on, and they are never offered to the AI assistant. The PBX page's own
  call controls behave as before.
- **PBX call control is audited.** Originate, hang up and transfer are the PBX
  actions that keep working in read-only mode, and they left no record of who
  used them. Each now writes an audit record (user, PBX, channel, destination)
  once the PBX accepts it.
- **OPNsense ping and traceroute work in read-only mode.** They are sent as
  POST requests, so read-only mode refused them, while MikroTik and pfSense
  probes kept working. They are now treated as reads. Diagnostics that change
  something, such as flushing the ARP table, are still refused. TrueNAS
  dataset, snapshot, scrub and upload writes now also check read-only mode
  directly instead of relying on every caller being an approved staged change;
  no caller bypassed it today.
- **A gateway that stops answering is backed off instead of polled harder.** A
  firewall that timed out on every request still got a full sync every five
  minutes and a health poll every two, each holding a database connection open
  while it waited, and each timeout was sent up to three times. Now:
  - the sync and the health poll share a per-gateway circuit breaker, stored in
    Valkey so every worker sees it: after repeated failures the gateway is left
    alone and one probe checks it at growing intervals (about 2, 4, 8 and then
    15 minutes), and a full sync the device did not answer backs the full
    sync off for
    15 minutes, then 30, 60 and up to 2 hours, even while the light health poll
    gets answers;
  - the reason is shown on the gateway (for example "Full sync backed off ...
    next probe in ~880s");
  - a sync stops at the first sign the device is in trouble (connect failed, a
    read timed out, the connection dropped) instead of sending every remaining
    section, and no database transaction stays open while it waits on the
    device;
  - a sync the device did not answer is recorded as failed, with the reason,
    and the gateway is marked offline when it could not connect. It used to end
    as a success, online and freshly synced;
  - the 15-minute drift check no longer contacts a gateway whose sync is
    switched off, that was deleted, or whose breaker is open.
- **Imported gateway data is complete for MikroTik and OPNsense.** RouterOS
  sends every value as text, which the database refused, so a MikroTik
  gateway's interfaces were never stored and its rules failed to import.
  OPNsense interfaces were stored without MAC, address, subnet, VLAN tag or
  type, because the import read only pfSense's field names, and OPNsense NAT
  rules were never imported. Values are now parsed before they are stored, each
  field is read under the normalized, pfSense and RouterOS names, and a value
  that cannot be parsed is left empty instead of failing the section.
- **A controller that answers again shows as connected on the next health
  check.** After a short network outage a controller could stay "unreachable"
  for about ten minutes after it answered again. The two-minute health check
  ran a full device listing of every controller, one after another, with no
  time limit, in a queue shared with long syncs. It now just connects to each
  controller (five at a time, 30 seconds each) in the quick queue. It no longer
  overwrites an error or syncing status set by discovery, and it no longer
  marks a controller as synced, which made a never-synced controller look
  freshly synced.
- **Periodic tasks use a Proxmox controller's saved API token.** The device
  status, controller health, device config and metrics tasks built their own
  login and left out the API token, so a token-only Proxmox controller was sent
  an empty username and password and flipped between unreachable and connected
  every few minutes. They now build the connection the same way as discovery
  and the controller page.
- **Device status polls ask each system for the identifier it understands.**
  The status poll asked every controller for a device by its MAC address. A
  Proxmox node has no MAC, so every poll requested a node called "None" and
  failed. The poll of OPNsense, pfSense, MikroTik and OpenWrt failed on every
  run because it misread the answer. Each controller type is now asked by MAC,
  node name or not at all, as it expects, and a device with nothing to ask by
  is skipped.
- **The scheduled discovery follows each controller's Auto sync and interval.**
  The five-minute discovery ran on every controller, whatever its **Auto sync**
  and **Sync interval** said, so switching auto sync off or raising the
  interval to spare a struggling device changed nothing. It now runs only on
  controllers with auto sync on, when their own interval is up. **Discover
  all** and **Sync now** still run when you ask.
- **The Discovery page's Discover buttons create devices.** **Discover** and
  **Discover all** answered "running" and added nothing: they ran an older copy
  of discovery that failed on every new device and also scanned disabled and
  deleted controllers. They now run the same discovery as the scheduled task
  and the controller page's **Sync now**.
- **A slow periodic task no longer gets a second copy running beside it.**
  Twelve scheduled tasks guarded themselves with a lock that expired before the
  task's own time limit, so a run slowed by one struggling device got a twin at
  the next tick, doubling the load on that device. Every lock now lasts at
  least as long as its task can run.
- **Device health, metrics views and metric alert rules have data.** The health
  score, the device metrics view and the anomaly rules read CPU, memory and
  uptime series that nothing recorded. They are now recorded every five
  minutes, from the values controller sync and discovery already keep for each
  device, together with temperature and the number of connected clients; no
  device is contacted for this. A metric threshold rule (for example "CPU above
  90%") could never fire, because it looked for an event named after the
  metric; it now reads the recorded metrics and alerts once per device in
  breach. Per-device and per-site traffic rates are still not recorded, so the
  traffic views stay empty, and the AI assistant's bandwidth answer now says no
  data is collected yet instead of reporting zero.
- **Several pages and tools no longer fail on fields that do not exist.**
  Filtering device health by type in Analytics answered with an error, the site
  comparison showed no firmware data for any site, the switch LLDP view failed
  for every switch with a neighbour, and the AI assistant's VLAN and device
  health tools failed on every call. Each read a field under a name the data
  does not have; they now read the right ones.
- **The bundled Prometheus can scrape FreeSDN.** In production the API serves
  `/metrics` only with `METRICS_AUTH_TOKEN`, which no install generated and the
  bundled Prometheus never sent, so on every pro and max install the API target
  was down and every API alert rule was dead. New installs generate the token,
  re-running `install.sh` adds it to an existing env file without changing any
  other secret, and Prometheus reads it from a private file. The Celery queue
  backlog alert is switched back on and now has data, and the Tasks page, which
  read queue lengths from the wrong Valkey database and always showed zero
  pending tasks, shows the real counts.
- **Database backups no longer crash-loop on a key with another user ID.**
  `pg-backup` encrypted only to `BACKUP_GPG_RECIPIENT`, and the pro and max
  templates set it to `backup@example.com`. A key with any other user ID
  imported fine, then every backup failed and the container restarted forever.
  An empty recipient now means the single key in the key file, and a test
  encryption at startup leaves backups off with a stated reason instead of
  crash-looping. Adding a key no longer needs a container restart: it is picked
  up within a minute. Backups are still never written unencrypted unless
  `BACKUP_ALLOW_PLAINTEXT=1` is set.
- **Tailscale keeps running, in its own container.** In the default
  (capless) VPN mode, `tailscaled` ran as a child of the API worker that
  handled the click, and died whenever that worker was recycled, which happens
  routinely; nothing restarted it, not even an API restart. It now runs in a
  new `tailscale` container on every tier, as a non-root user with no
  capabilities and a read-only filesystem, in about 30 to 50 MB of memory. It
  stays idle and contacts no Tailscale server until you use Tailscale; from
  then on it starts on its own, and Docker restarts it if it stops. The API
  and workers drive it over a shared socket, keep working while it is
  stopped (Tailscale then shows as not running, at once), and no longer hold
  the node's keys. With `VPN_MODE=userspace` the workers now reach tailnet
  addresses too. Separately, after a short upstream outage Tailscale stayed
  offline for about 15 minutes, waiting out the kernel's retransmission
  timeout on a dead connection; it now gives up on a dead connection after
  about 100 seconds, and the API and VPN containers do the same for their
  database and Valkey connections during a failover.
- **Two spellings of one MAC can no longer share a phone's provisioning file.**
  The phone's config file is named after its MAC in one canonical form, but
  MACs were stored as typed, so the same MAC in different case or separators
  could be saved twice, in different sites. Provisioning either one wrote the
  same file, so a user who manages phones on one site could replace the SIP
  server, account and admin password a phone on another site receives. MACs are
  now stored as `aa:bb:cc:dd:ee:ff`, existing ones are rewritten (see
  Upgrading), and adding or changing a phone onto a MAC another live phone
  holds is refused.
- **PBX background tasks log in.** The call history, extension sync and
  extension state tasks sent an empty password and no AMI login, so they could
  not connect to any PBX. They now build the PBX connection the same way as the
  PBX pages.
- **Recorder health and alert polls contact only Hikvision recorders.** Every
  NVR, including ONVIF and other vendors' recorders, was sent Hikvision
  requests with its stored login twice a minute, failing every time.
- **An unreachable Proxmox cluster no longer reports healthy storage.** A
  cluster that did not answer read as "no pools", which the storage health
  check and the storage monitor reported as healthy. It is now reported as not
  answering, and a node whose storage cannot be read shows an unavailable pool.
- **Fabric: a notify step that reaches no one fails.** A notify step with no
  channels, only unknown channel names or no recipients reported success while
  alerting no one. It now fails with `NOTIFY_NO_TARGET`. Quiet hours and muted
  categories still count as success.
- **Fabric triggers that could never fire.** VLAN and WiFi created, updated and
  deleted events, `gateway.sync.completed` and `gateway.brain.offline` were
  published without their organization, so no Connection could fire on them and
  the live view could not show them. They now carry it. Of the seven
  `access.door.*` triggers, none was ever published: remote lock and unlock now
  publish `access.door.locked` and `access.door.unlocked`, and the other five
  are no longer offered.
- **Tabs no longer reload the whole page.** Switching a tab that is part of the
  address (site, switch, firewall, VPN, device list and others) rebuilt the
  page: a fade, a refetch, and lost filters, search, selection and scroll
  position. Switch, access point, PoE, VPN, VLAN and WiFi tabs also flashed a
  full-page "Loading module..." spinner. Tabs now switch in place, and a page
  that is still loading shows a page-shaped placeholder.
- **Refresh buttons show that they are refreshing.** A refresh of data that was
  already on screen gave no sign it had started, so the button looked broken.
  It now spins and is disabled until the new data arrives, on page headers and
  on the access point detail page.
- **Discovery and Topology ask for a site.** In the All Sites view they sent
  you to the dashboard without a word, including from the sidebar, bookmarks,
  the command palette and **Add device**. They now show a short explanation and
  the list of sites to choose from.
- **Clearing a selection unticks the rows.** On Devices, Controllers, Sites,
  VLANs, WiFi and Clients, clearing a bulk selection hid the action bar but
  left every box ticked, and the next tick brought the old selection back. The
  device bulk reboot and delete confirmations now say how many devices, what
  happens to them, and that a deleted device a controller still reports comes
  back on the next sync. Right-aligned and fixed-width table columns now get
  their alignment and width.
- **Settings > Access no longer shows "Write access is ON" when it does not
  know.** The read-only switch showed a stored default (read-write) until the
  real mode loaded, and kept showing it if loading failed. It now shows only
  what the server reports, says the mode is unknown while loading or after an
  error (with **Retry**), asks for confirmation before turning writes on, and
  says so when the server applied a different mode from the one requested.
- **Controller pages show real values.** Hosts read `host:undefined`, a missing
  interval read `undefineds`, an unreachable controller showed as "Unknown" or
  "Error", and unmapped statuses read "Neutral". Discovery's controller table
  showed an empty type and grey status for every controller, and its search
  could crash the page; the scan wizard printed a stray separator. All now show
  the controller's real type and status.
- **Vendor configuration values are readable.** Switch DHCP, gateway IPsec
  status and gateway health cards printed `[object Object]` or raw JSON. They
  now show Yes/No, short lists, key-value pairs, or a count for anything
  larger.
- **Call History works as a list.** Every column offered sorting that did
  nothing; each now sorts by what it shows. The page had two search boxes; it
  has one. Counts computed from the newest 500 records now say "500+" instead
  of presenting a total. See Added for the import itself. Voicemail still lists
  no messages: nothing imports them yet, and the page says so.
- **The Alerts console shows readable labels.** Status, severity and security
  event codes (`firing`, `permission_change`) were printed raw and in English
  only; they are now translated or made readable, and the five summary cards no
  longer leave one alone on a second row.
- **Nothing is cut off at phone width.** Header buttons on device and gateway
  detail pages, Alerts and Cameras, the Backups action bar and rows, the Logs
  activity card and the Security event lists ran past the screen edge, where
  they could not be reached. They now wrap or stack. Security event rows can be
  opened from the keyboard, and a row with an invalid timestamp no longer
  crashes the page.
- **The SLA page no longer crashes from its Reports tab.** An unexpected answer
  for reports or schedules replaced the whole SLA page, policies and breaches
  included, with an error.
- **The dashboard traffic widget shows its totals.** It drew one cumulative
  counter reading as a chart (a single dot), clipped its axis labels, and its
  time range buttons changed nothing. It now shows Received and Sent totals
  until there is a real time series to chart.
- **Bulk user delete says how many.** It asked 'Delete user "users"?' whatever
  was selected. It now asks "Delete N users?" and lists the accounts, in the
  app's own dialog instead of the browser's.
- **Smaller interface fixes.** The WiFi table no longer nests a button inside a
  button, the Log Explorer keeps a row's expanded state on the right record,
  the permission matrix tells screen readers whether each permission is
  granted, the Ceph tables no longer log rendering errors, and the camera
  detail page no longer requests the current page again while its stream is
  starting.
- **The online demo.** Controller, camera, user, SLA report and capability data
  now match what the API returns, so the Controllers, camera detail, Users and
  SLA pages and the capability badges show what a real install shows, and
  Settings > Access reports the demo's read-only mode.
- **The read-only switch survives a cache loss and cannot override the
  environment.** The switch in Settings > Access was kept only in Valkey, so
  flushing or losing Valkey could turn writes back on. It is now stored in the
  database with Valkey as a cache, and `ADAPTER_READ_ONLY=true` always wins:
  Settings > Access shows both sources and refuses to turn writes on while the
  environment enforces read-only, saying where to change it. A process that
  can read neither store refuses writes.
- **Zero-touch provisioning applies a profile's configuration template.** The
  template merge read a field that does not exist, so applying any profile
  with a template failed before anything was sent, and adoption ignored the
  template entirely. Both now push the profile merged over its template.
  **Apply profile** now needs `force=true` and no longer reports a push the
  device cannot do.
- **Cameras page tabs switch in place.** Dashboard and List remounted the page,
  losing the search and selection; the list's **Clear** now unticks its rows.
  PTZ tour editing and deleting need the `cameras.manage_ptz` permission and
  are shown disabled with the reason, and the live view lists the camera's own
  presets instead of four made-up ones.
- **Gateway pages say when the gateway was busy.** A panel showing the last
  answer read is marked "As of 14:02, device busy"; a read that has to wait
  says "Device busy, retrying" and retries on its own instead of showing an
  error; a sync skipped for a busy gateway is labelled as a skip, not a
  failure.
- **Every port of a large switch is listed.** A switch's port table only ever
  drew about 22 rows, so the remaining ports of a 48-port switch could not be
  reached from it. The port table and the access-point list are now compact,
  sortable tables, and a table row opens only from its own content, so
  choosing an item in a row's menu no longer also opens the row.
- **VLAN and WiFi deletes say when the controller did not confirm.** FreeSDN
  showed a delete as done even when the controller had not confirmed it; it
  now says the network may still exist on the controller.
- **Phones and PBX deletes ask first and report what happened.** Deleting a
  single phone or PBX now asks, a bulk delete says how many were deleted and
  why any were not, and failed reboots, schedule changes, PBX deletes and
  evidence-hold releases show the server's reason. The camera live view's
  centre PTZ button is labelled "Go to preset 1", which is what it does.
- **Network pages tidied at desktop and phone width.** Discovery topology is
  readable in dark mode, stat cards no longer cut long values or labels,
  header buttons share one height, table headers read at one size, the
  switch list stacks on a phone, and no network page scrolls sideways at
  390 px.
- **Confirmations say what will happen.** About 70 delete, reboot, block and
  similar actions asked through the browser's own prompt; they now ask in
  FreeSDN's dialog, naming what is affected and what happens. Bulk **Block** on
  the Clients page now asks first.
- **More of the interface works on a phone.** The AI Assistant chat, Health
  alerts, Hypervisor nodes and storage, camera recordings, detection and
  holiday settings no longer run off the screen.
- **Translations and honest copy.** The Storage pages and SLA reports are
  translated into Spanish and Chinese; the Add TrueNAS dialog no longer says
  FreeSDN never writes to the appliance; the Access Control page says exactly
  what its capability record says (experimental, API only, door control
  refused); Collector severity colours meet WCAG AA contrast in both themes.
- **Deleting one edge agent no longer switches off the site's WireGuard
  connection.** It disabled the site's whole WireGuard configuration, cutting
  off every other agent there. Only the deleted agent loses access now, and
  its open connection is dropped.
- **The 802.1X push and authentication-event sync use the controller's
  HTTP/HTTPS setting.** They passed it under a name no adapter reads, so a
  controller reached over plain HTTP was spoken to over HTTPS.
- **Switching a module off stops its background polling.** The module's
  pages disappeared, but its scheduled tasks kept contacting its devices.
- **Disabling a module also closes its vendor pages' API.** The Proxmox,
  FreePBX, TrueNAS, OPNsense and pfSense routes stayed callable after their
  module was switched off. They now answer 403 with `module_disabled`. Omada,
  UniFi, MikroTik and OpenWrt serve several modules and stay open.
- **The PBX connection test uses the saved PBX's login.** With a blank
  username the test logged in as `admin` while the saved PBX used an empty
  name, and the test dropped the OAuth2 credentials, so a PBX connected
  through the Admin API failed the test while its syncs worked. Both now use
  the same login, and a failed test says which login it tried.
- **Recorded webhook deliveries are no longer lost.** A crash between sending
  and recording, a lost task, or a retry that never ran could drop a delivery
  for good. Each delivery is recorded before it is sent and swept up again if
  it is stuck, so a receiver may get a duplicate (with the same
  `X-Webhook-Event-Id`) but not a gap. One window remains: an API worker that
  stops in the instant between taking an event and recording its delivery
  loses that event; a durable outbox for it is planned.
- **Event history and webhook delivery records are kept 30 days.** Events
  were kept 90 days and webhook deliveries forever. `EVENT_RETENTION_DAYS`
  (default 30) sets both; a delivery whose dead-letter entry is still within
  the window is kept with it.
- **Error messages say what the server said.** About 230 places in the
  interface read the error text from a field the server does not send, so an
  operator saw a generic "Operation failed" instead of which field was
  invalid, why a device refused a change, or that read-only mode was on. They
  now show the server's own message and field errors, a readable message for
  a network failure or timeout, and the request ID for an internal error.
- **Dark theme and tables are cleaner.** In the dark theme, checkboxes, date
  pickers and scrollbars are dark too, and every focusable control shows the
  same keyboard focus ring. Tables no longer offer sort arrows on columns that
  cannot be sorted, show an error with **Retry** when loading fails, and line
  numbers up. Copy buttons say "Copied" only when the text reached the
  clipboard, and copying works when FreeSDN is opened over plain HTTP.
  Maturity badges are translated into Spanish and Chinese.
- **Omada: FreeSDN no longer logs in to the controller again on every
  sync.** The controller answers a list request sent without paging with
  "Invalid request parameters", and FreeSDN read that code as an expired
  session: it logged in again and retried, about six extra logins per sync
  cycle (around 1,500 a day), each leaving the previous session open on the
  controller. Codes are now read as the controller means them, and FreeSDN
  logs in again only when the controller really ends the session (it
  redirects to its login page), once however many reads are in flight. On
  6.x controllers, VLANs, connected clients with their Wi-Fi details, switch
  port profiles and controller status are read in the forms the firmware
  serves, so they sync again, and endpoints the firmware does not offer stop
  logging errors every cycle. Switch port reads no longer fail when a session
  expires mid-sync. Writes to port profiles on 6.x are unchanged and not yet
  verified against a real controller.
- **Tailscale reconnects after Disconnect.** After Disconnect, setup offered
  "Start daemon", which waited and then failed. It now shows "Disconnected"
  with a Reconnect button (also on the VPN overview) that keeps the node's
  name, routes and settings; a daemon that is not running reads "Not running".
- **One device lock per recorder.** A recorder saved by hostname is locked
  under that one identity by the camera pages and its health poll alike, so
  camera writes and patrols no longer overlap a poll of the same NVR.
- **Retired organizations and deleted agents lose their live connections at
  once.** Deleting or deactivating an organization takes its members' live
  connections off every API process straight away (they stop receiving
  updates first, then are closed together), not only at the next five-minute
  recheck (other API processes are told through Valkey; while Valkey is
  unreachable they close those connections at that recheck instead),
  and a database error during that recheck now closes the connection rather
  than keeping it. Deleting an edge agent drops its connection everywhere too.
- **Smaller fixes.** Decommissioning a phone asks first and says what it does;
  checkboxes in the phone, PBX and extension tables name their row; a
  gateway's Version card shows the stored version, marked "(stored)", when the
  live read fails; the organization status switch is disabled, with the
  reason, for org admins; `/gateway` opens the firewall gateways page.
- **Tailscale reconnect keeps the node's settings, and a hung daemon is
  restarted.** Disconnect then Reconnect reset the node's name, advertised
  routes, exit node, shields-up and DNS settings; they are now kept, and a
  logged-out node is asked to log in again instead. The `tailscale` container
  stops a daemon that runs but has not answered for about two minutes, so
  Docker brings it back; a node waiting for its login is never restarted.
  `/vpn/runtime` reports the daemon reachable only when it answers, and
  auto-reconnect no longer runs Tailscale commands while the daemon is down
  or logged out. `TAILSCALE_NO_LOGS_NO_SUPPORT` also covers the optional
  access addon (`docker-compose.tailscale.yml`; rebuild its image).
- **`VPN_MODE=userspace` no longer makes every device unreachable.** In that
  mode every HTTP client is sent through the overlay's SOCKS5 proxy, but the
  package that lets the clients speak SOCKS is not in the image, so building
  any client failed and every device, local ones too, became unreachable. The
  SOCKS support (`socksio`, `aiohttp-socks`) is now part of the image, so
  device clients reach tailnet addresses and MagicDNS names through the proxy;
  if it is ever missing, clients connect directly as with the default
  `VPN_MODE=off` and the gap is logged once. The default mode was never
  affected.
- **A NetBird daemon nobody set up no longer costs five seconds per check.**
  The compose file points every install at the VPN sidecar's NetBird daemon,
  but only installs that run the optional VPN container have one. Without it,
  every VPN status check waited out a five-second timeout and logged "Failed to
  get Netbird status:" at error level with nothing after it, about 150 times a
  day. A port nothing listens on is now recognised at once and reported as not
  running, and a real timeout says what timed out.

### Added

- **Configuration backup schedules from the Backups page.** Each device's
  scheduled configuration backup can be switched on or off and set to run
  every 6 to 168 hours; **Schedule** and **Back up now** are shown disabled,
  with the reason, to users who cannot manage them.

- **A stalled worker queue shows up.** `/health/detail` (component
  `celery_queues`) and Prometheus report each Celery queue with its last
  heartbeat, and a new alert fires when a queue stops being consumed, so a
  stopped I/O worker no longer hides behind a healthy default queue. A queue
  this install does not run is shown as not consumed, not as stalled.

- **Device configuration backup for OPNsense and OpenWrt.** Every OPNsense and
  OpenWrt gateway now gets a versioned, encrypted history of its running
  configuration, on the Backups page. It is read-only and gentle on the device:
  once a day by default (6 to 168 hours per device), a new device's first
  export spread 10 to 70 minutes out, one export per device at a time, a
  two-minute limit, growing back-off after failures, and never as part of a
  sync. A gateway whose sync is switched off, or that belongs to a deleted or
  deactivated organization, is not contacted. A new version is kept only when
  the configuration changed, and the newest 30 are kept. Versions and diffs are
  shown with every password, key and secret replaced by a fingerprint, so a
  diff shows that a secret changed but never its value; viewing them needs
  `firewall.view`. **Back up now** (`firewall.manage_rules`) takes one export
  and is refused while one runs or within ten minutes of the last. Downloading
  the original file, to restore it through the device's own interface, needs
  `controller:write` and the super admin role and is audit-logged first.
  FreeSDN does not restore configurations. Other vendors are not covered yet.
- **Database backup status in the app.** The Backups page tells admins whether
  this install has database backups at all, and why not: on a fresh install it
  says plainly that there are none, gives the reason `pg-backup` reported (no
  key, a directory where the key file should be, an unusable recipient) and the
  command to fix it. `/health/detail` gains a `database_backups` component that
  is degraded while there is no recent restorable backup (the public `/health`
  is unchanged), and super admins get a notification once a day while backups
  are failing, stale or off, and once when they work again.
- **Guided database backup key setup.** `scripts/backup-keygen.sh` creates the
  backup key pair in a throwaway container with no network, installs the public
  key, and hands the private key over once (on screen or to a file you name),
  passphrase-protected by default. FreeSDN never keeps the private key, and it
  hands it over before installing the public key, so backups are never
  encrypted to a key nobody holds. The installer creates an empty key file so
  Docker does not turn the path into a directory, and ends with the command to
  run when no key is present.
- **Call history import from FreePBX.** Call records are imported from each PBX
  every 15 minutes, from the newest stored call onward (the first run reads up
  to seven days back), without duplicates. It needs a PBX connected with a
  FreePBX Admin API (OAuth2) application; a PBX without one is marked
  unsupported and not contacted, and asking it for call records returns "not
  supported" instead of an empty list. It skips organizations that switched the
  VoIP module off. The import has not yet been tested against a real PBX; if
  the PBX's API does not offer the expected fields, the import reports an error
  and writes nothing.
- **Events for state changes.** Discovery now publishes `device.status.changed`
  when a controller reports a device going offline or coming back, once per
  change. Controllers publish `controller.unreachable` and
  `controller.recovered`, and a failed gateway sync publishes
  `gateway.sync.failed`; `gateway.sync.completed` now carries its organization
  so it reaches webhooks and the live view. The controller and gateway failure
  events carry the error type only, never the device's message. All four are
  offered on the Integrations page under Controller Events and the new Gateway
  Events. `discovery.started`, `discovery.completed` and `discovery.failed` now
  come from every discovery run, scheduled or manual, not only from the
  Discovery page's buttons.
- **Choose table columns.** Tables can offer a column picker, remembered per
  browser, with a reset; the device table uses it and hides Memory by default
  so Ports and Last seen fit. Clickable rows open with Enter or Space, and
  sortable headers announce their sort order.
- **Capability badges on more pages.** The capability grade now also shows on
  Collector, Log Explorer, Storage, Marketplace, Plugins, Security, Backups and
  PBX Systems.

- **Tailscale sends no logs to Tailscale Inc. by default.** `tailscaled` now
  starts with `--no-logs-no-support`, so it no longer uploads its diagnostic
  logs to Tailscale Inc.; Tailscale's support then cannot see this node's
  logs. Set `TAILSCALE_NO_LOGS_NO_SUPPORT=false` to allow the upload. This
  covers the `tailscale` container, the optional VPN container and the
  optional access addon.
- **Omada controllers on firmware 6.3** are listed as supported, after the
  reads were checked against a real 6.3 controller. Writes to switch port
  profiles on 6.x are not yet verified on a real controller.

### Changed

- **Configuration writes are recorded in the staging ledger.** Writes made
  from the network, switch, PoE, access point, device, controller, UniFi,
  camera, ZTP and VPN pages, and scheduled PoE changes, are now staged and
  applied in the same request, so the ledger shows who changed what, when, and
  the result; the pages behave as before, and read-only mode refuses every one
  before the device is contacted. Reboots, PoE cycles, patrol start and stop,
  backups and service restarts leave an audit record (user, device, action,
  result) once the device accepts them. Every firewall gateway change (rules,
  NAT, DNS, DHCP, VPN, shaper, IDS, backups, firmware), PBX extension and
  ring-group changes, phone provisioning, cloud-init changes, configuration
  rollback, drift remediation, 802.1X and roaming pushes and bulk operations
  are recorded the same way. Backups written to a TrueNAS storage target are
  the exception: they create and remove their own backup dataset, as backup
  storage rather than device configuration, and are not held back by
  read-only mode.
  In read-only mode these now answer 403 before FreeSDN contacts anything
  (some answered 502, 500 or 200 with every item failed before).
- **A change to a busy device waits its turn.** A write to a device another
  poller is talking to waits up to 5 seconds, then reports "device busy"
  without sending anything (`DEVICE_WRITE_SLOT_WAIT_SECONDS`).
- **A delete the device refuses keeps FreeSDN's record.** Deleting a VLAN,
  WiFi network or site-to-site tunnel that the controller or gateway refused
  to remove used to delete FreeSDN's record anyway; it is now kept and the
  reason shown, and `local_only=true` removes only FreeSDN's record when that
  is what you want. A site with two or more controllers no longer fails with
  an error on VLAN delete.
- **Distributing VLANs to limbs and through the distribution engine checks
  every device first** and stops at the first refusal, and no write reaches a
  removed (soft-deleted) gateway. Devices already changed before a later
  refusal keep the change: removing a VLAN that may have existed before would
  be unsafe, so the engine reports the steps to undo by hand.
- **Roaming and cloud 802.1X settings reach the controller.** Roaming
  (802.11r/k/v) settings were sent with FreeSDN's own id, which the controller
  did not recognise, and 802.1X pushes to cloud-connected Omada controllers
  could not authenticate. Both now use the controller's own id and connection.
- **VLAN distribution to limbs works beyond Omada.** Every limb was called the
  way only Omada accepts; each vendor now gets its own call.
- **Full-configuration pushes say plainly that they cannot apply.** No adapter
  can apply a whole configuration yet, so configuration rollback, drift
  auto-fix and bulk configuration push now refuse with that reason before
  staging or contacting anything (rollback answers 501), instead of failing
  part-way.
- **Gateway diagnostics respect read-only mode.** Diagnostics backup and
  service restart are refused before the gateway is contacted while read-only
  mode is on. Camera and device writes and actions now take the device's turn
  like every poller (camera PTZ movement, a live control, excepted), and a live MJPEG camera feed ends within five minutes of
  its viewer being signed out or disabled.
- **Outbound connections share one builder.** Fourteen clients that talked to
  devices, controllers and configurable AI providers built their own HTTP
  connection, without the 8-second connect limit or the VPN proxy; they now
  use the shared builder, and a check stops new ones.
- **Configuration versions are recorded again.** Recording a device's
  configuration version failed on PostgreSQL every time (a locking query the
  database refuses), so config pushes, rollbacks and drift remediation kept no
  version history, and the failure also undid the rest of the request.
- **Configuration rollback and the 802.1X push report what really happened.**
  Rollback called a method no adapter has, so every rollback failed; it now
  calls the full-config push and says when a device type cannot take one. The
  802.1X push recorded a refusal as "pushed"; it is now recorded as failed.
- **Site-to-site tunnels and Distribute VLAN are checked on every device
  first.** Every device is checked before anything is applied, and if any one
  fails that check nothing changes. A device that refuses after others
  accepted stops the push; a tunnel's accepted side is removed where FreeSDN
  can find it (see Known issues), VLANs are left as they are, and the result
  is reported per device.

- **Pollers take turns at each device.** Discovery,
  status sync, health checks, gateway sync, drift checks, configuration
  backups, and the camera, phone, Proxmox, storage and Omada monitors now take
  turns at each device, shared across every worker, and skip a cycle while
  another one is talking to it, saying why on the device ("Device busy:
  gateway full sync since 12:03 UTC"). A device that stops answering is left
  alone and probed by one poller until it answers. A typical OPNsense gateway
  now gets about 70 requests an hour from FreeSDN, down from about 276. The
  turns are kept in Valkey: while Valkey cannot be reached, pollers go ahead
  rather than stop, and a device added once by hostname and once by address is
  treated as two devices. Camera PTZ movement is a live control and does not
  wait its turn, so it can overlap a poll of the same camera; saving a preset
  does wait.
- **Every page that reads a device live waits its turn.** Omada, UniFi,
  MikroTik, Proxmox, TrueNAS, camera and NVR, phone and PBX pages, like the
  gateway pages, wait up to 2 seconds for a device another poller is talking
  to, then show the last data read from it with its time (secrets are masked
  in the kept copy, and it is only served to callers with the same access).
  Device logs and diagnostics are never kept, so those pages answer "device
  busy" instead. With nothing to show they answer "device busy" with a retry
  time, and the interface retries on its own. The Proxmox task tracker, call-record import,
  VPN and tunnel pings, RADIUS checks and the overlay monitor take turns too.
- **Omada controllers are no longer logged into every 2 minutes.** The health
  check keeps its session and asks whether it is still logged in; controllers
  that need a fresh login to be checked are checked every 5 minutes
  (`CONTROLLER_LOGIN_PROBE_INTERVAL_SECONDS`).
- **Slow devices no longer hold database connections.** The Proxmox, storage,
  camera, phone and drift checks read the database, talk to the device, then
  write, so a setting saved during a poll is no longer overwritten.
- **A crashed worker frees its device within 90 seconds,** instead of leaving
  it "busy" for up to 16 minutes.
- **Gentler default polling, and every interval is a setting.** Firewall
  health every 5 minutes (was 2), device status every 5 (was 1), NVR health
  every 5 (was 1), Omada alerts every 5 (was 2), controller discovery at most
  every 10 minutes. NVR alert ingest stays at 30 seconds, because a recorder
  only returns the events it currently holds.
- **Gateway pages show data "as of" a time when the firewall is busy.** A live
  read waits up to 2 seconds for the gateway, then shows the last data read
  from it with that time, instead of adding another request to a busy box.
- **Discovery holds no database transaction while a controller answers.** It
  reads first and writes in a short transaction afterwards, so a slow
  controller no longer ties up a database connection.

- **Requests to devices are never repeated after a timeout.** Every adapter
  that retries now follows one rule: a timeout or refused connection is not
  sent again, a dropped connection or a 502, 503 or 504 is retried only for a
  read, and a write is sent once. Before, several adapters (OPNsense, Omada,
  Proxmox, Hikvision, Grandstream, FreePBX) sent a timed-out request up to
  three times, so one slow read could hold a sync for minutes and add load to a
  device that was already struggling. OPNsense reads now time out after 30
  seconds instead of 60; writes keep 60.
- **Gateway full syncs run at most every 30 minutes by default, spread out.**
  Full syncs ran every 5 minutes: a site's main gateway on every cycle whatever
  its interval, and other gateways at their default 300-second interval. Now a
  gateway's own sync interval is used when it is longer than 30 minutes, each
  gateway gets a fixed offset so gateways added together do not sync together,
  and the main gateway follows the same rule. On an OPNsense whose rules exist
  only in its configuration file, the whole configuration was downloaded on
  every sync; it is now downloaded at most every six hours, and the last
  imported rules are kept in between. The health poll and drift checks keep
  their own schedules. `GATEWAY_SYNC_MIN_INTERVAL_SECONDS` (300 to 86400)
  changes the 30-minute floor for a gateway that can take more.
- **Phone discovery scans never guess passwords unless you ask.** A scan
  without credentials logged into every phone it found as `admin`/`admin`, and
  with your credentials it still tried `admin`/`admin` as well. Grandstream
  phones lock their admin account after failed logins. A scan without
  credentials now only identifies phones (vendor, model, MAC, IP) without
  logging in, and a scan with credentials tries only yours. Trying the factory
  default is a per-scan choice, **Try factory default login**, off by default
  and shown with a lockout warning.
- **Database transactions cannot sit idle forever.** PgBouncer now closes a
  client that stays idle inside a transaction for 5 minutes, and PostgreSQL
  does the same after 10 minutes for direct connections. A few stuck
  transactions could otherwise use up the connection pool and stall every
  request. The startup migration lock keeps itself alive, so a long migration
  is not cut off.
- **Device metrics are no longer fetched from each device.** The task that
  logged into each online device's controller every five minutes to fetch
  metrics, which were then discarded, no longer runs; the recorded metrics come
  from data FreeSDN already has (see Fixed).

### Upgrading

Rebuild the images and recreate every container: the API container now runs
with an init process, the API and VPN containers use a shorter TCP
retransmission limit, the API and worker mount the database backup volume
read-only, Prometheus starts through a new entrypoint, and PgBouncer and
PostgreSQL pick up their new idle limits when they restart.

- **Migrations.** Four migrations run when the API starts.
  `031_device_config_backups` adds the configuration backup tables; going back
  below it is refused while any configuration snapshot exists.
  `032_phone_mac_canonical` rewrites every phone MAC to `aa:bb:cc:dd:ee:ff`
  form. Where two live phones turn out to share one MAC, nothing is merged:
  both are kept and flagged, provisioning either is refused until you delete or
  re-address one, and the unauthenticated config pull answers "no config" for
  them. A MAC that does not parse is left as it is. Going back below 032 is
  refused while two phones share a MAC.
  `033_platform_settings` stores the read-only switch in the database,
  copying the value Valkey held. Going back below 033 with read-only saved
  writes read-only into Valkey, where the older release reads it, and checks
  it; if Valkey cannot be written, the downgrade is refused. Also set
  `ADAPTER_READ_ONLY=true` for the older release, so losing Valkey keeps it
  read-only. `034_change_groups` lets staged changes be grouped.
- **If Valkey is down during the upgrade, read-only mode is switched on.** The
  read-only switch moves from Valkey into the database. When the upgrade cannot
  read the old value, it saves read-only, the safe choice; if this installation
  should write to devices, switch it off in Settings > Access afterwards.
- **Tailscale access addon.** `docker-compose.tailscale.yml` now drops all
  capabilities and runs with a read-only root filesystem; rebuild its image.
- **Read-only switch.** With `ADAPTER_READ_ONLY=true` in the environment, the
  Settings switch can no longer turn writes on; change the environment
  instead. The development compose file sets it, so a development install
  stays read-only until the variable is changed.
- **Tailscale.** `up -d` (or re-running `install.sh` with your tier) builds
  and starts the new `tailscale` container. An enrolled node comes up in it
  from the existing `tailscale_state` volume without enrolling again. If its
  log says the node state is not readable by uid 1001 (state written as root
  by the optional VPN container or the development image), run the `chown`
  command it prints, once. With `docker-compose.vpn.yml` the new container
  stands by and the VPN container keeps running Tailscale. `VPN_MODE` from
  your env file now applies to the workers as well as the API.
- **Known issue: LogDB maintenance jobs show as failed.** A LogDB built since
  2026-11-12 runs PostgreSQL 18.7, and TimescaleDB 2.30.2 then records every
  background maintenance run (retention, compression, aggregate refresh) as
  failed with `cannot drop portal "" while it is being set up`, although the
  work completes. This is an upstream TimescaleDB defect, fixed from 2.32.1;
  FreeSDN will move to that release when it is out. Do not downgrade the LogDB
  to PostgreSQL 18.6: a LogDB that ran 18.7 refuses writes after a downgrade.
- **Tailscale log upload.** Tailscale's diagnostic log upload to Tailscale
  Inc. is now off unless `TAILSCALE_NO_LOGS_NO_SUPPORT=false` is set; the
  daemon picks this up when its container is recreated.
- **Phones without a saved web login are no longer polled.** The phone health
  check used to try `admin`/`admin` on them. Save each phone's web login to
  have it checked.
- **Phone scans and connection tests need explicit credentials.** API callers
  of the phone scan, connection test and bulk connect must now send a username
  and password; they are no longer filled in as `admin`/`admin`. To let a scan
  try the factory default, send `try_default_credentials: true`.
- **Call history** is imported only from a PBX connected with a FreePBX Admin
  API (OAuth2) application. A PBX connected with a web session login keeps an
  empty call history.
- **Metrics token.** Re-run `install.sh` with your tier (it keeps your existing
  secrets) to add `METRICS_AUTH_TOKEN` to an existing env file, or add it
  yourself. Until then the bundled Prometheus cannot scrape the API.
- **Database backups.** Run `./scripts/backup-keygen.sh --env-file <your env
  file>` once the stack is up if the installer or the Backups page says backups
  are off, and keep the private key it hands over. If Docker already created
  the key path as a directory, remove it first (`sudo rmdir <path>`). An
  existing env file that still sets `BACKUP_GPG_RECIPIENT` to
  `backup@example.com` should set it empty unless your key carries that user
  ID; otherwise backups stay off with the reason "recipient unusable".
  `/health/detail` reports degraded until a recent backup exists, so adjust any
  monitor that watches it.
- **Local backup storage.** A local or NFS storage location outside
  `/data/backups` is kept but marked as needing attention, and every backup,
  test, download or restore through it is refused (the backup is marked failed
  with the reason and a high-severity event is published). Move it under
  `/data/backups`, or list its directory in `BACKUP_LOCAL_EXTRA_ROOTS`
  (comma-separated absolute paths) in the server environment.
- **Webhooks start delivering.** Webhooks and integrations you enabled before
  will now receive real events; review them. A receiver on your own network
  (for example n8n, Node-RED or Home Assistant) must be listed in
  `WEBHOOK_ALLOWED_HOSTS` (comma-separated host names or addresses); loopback,
  link-local and cloud metadata addresses stay unreachable whatever is listed.
  A webhook created from a template earlier keeps the old event names, most of
  which nothing publishes: edit its events or apply the template again.
- **Retired organizations.** Members of an organization that was deleted or
  deactivated before this release are refused from their next request. After
  an organization is reactivated its users sign in again; sessions from before
  stay revoked, and API keys work again.
- **Operators and camera access.** Operators lose the camera-access
  permission: they can no longer manage per-camera grants or fetch RTSP
  addresses that carry the camera's login (use live view in FreeSDN, or give
  the user site admin rights). A custom role that needs either keeps it by
  holding `cameras.access`. A saved RTSP address that points at a different
  host from the device whose login it would carry now opens without the login.
- **Camera permissions.** A custom role that should configure PTZ presets,
  tours or auto-tracking, or use two-way audio, needs `cameras.manage_ptz`.
- **Configuration backups start on their own.** After the upgrade, every
  OPNsense and OpenWrt gateway gets its first configuration export 10 to 70
  minutes later, then one a day. A gateway whose sync is switched off is not
  contacted. Turn a device's backups off, or change how often they run, from
  its **Schedule** button on the Backups page.
- **Fabric.** A Connection whose notify step reaches no one now fails with
  `NOTIFY_NO_TARGET` instead of succeeding. The `access.door.granted`,
  `denied`, `forced`, `held_open` and `alarm` triggers are no longer offered;
  they never fired.
- **Controllers with Auto sync off** are no longer discovered on schedule. Use
  **Sync now** or **Discover all**, or switch Auto sync on.

### Known issues

- **LogDB maintenance jobs show as failed** on PostgreSQL 18.7 (see
  Upgrading); the work completes, and TimescaleDB 2.32.1 fixes the status.
- **Tunnel tear-down can miss a tunnel's gateway resources.** Removing a
  site-to-site tunnel, or undoing one side of a failed push, finds the
  gateway's VPN resources by the tunnel's id, which a tunnel created from a
  template may not carry, so they can stay on the gateway. Check the gateway
  after removing a tunnel; recording the exact resources is planned.
- **A partly failed gateway sync is still shown as synced.** When a gateway
  answers but some sections (for example NAT) fail to read or import, the
  sync is marked successful and does not back off; only a gateway that does
  not answer is backed off.
- **A PoE schedule counts as done when any of its devices succeeded,** so a
  device that missed the change is not retried until the next window.
- **Secrets inside free text are found by their form.** In the backup viewer
  and the copies kept while a device is busy, values under secret-named
  settings are always masked, and a value holding a URL login or a
  credential-like name before "=" or ":" is hidden whole, so a long URL with
  one password in it is shown only as a fingerprint, and a few ordinary
  values (a description like "key rotation: weekly") are hidden too. A
  secret written into free text with no such name is not recognised, nor
  are a few contrived forms found in review (a name a device's own parser
  rewrites, such as "mfa.backup.codes" read as "mfa_backup_codes"; a
  form-shaped value in a public-key field); these are tracked for 26.12.
  Viewing backups needs the firewall view permission; downloading the
  original needs a super admin.
- **Configuration pushes through an edge agent are not in the change
  ledger.** They are confirmed, refused in read-only mode, checked against the
  site's access level and audited before they leave, but they are not staged
  for review the way adapter changes are.
- **A task for an edge agent that is offline is not sent when it reconnects.**
  The request says the task was recorded but cannot be delivered; send it
  again once the agent is back.
- **Pre-checks contact devices before taking their turn.** The checks that
  run before a distribution or tunnel push talk to each device without waiting
  for a poll to finish.

## [26.11.0] - 2026-11-11 - Security maintenance

The November security release. In the two weeks after 26.10.4, advisories were
published against Caddy, two Go libraries, the Go standard library and
toolchain, CPython, three Python packages, FFmpeg, Valkey, PgBouncer, and
Kerberos and SQLite in the database images' Debian base. The weekly scheduled
run of the public checks on 9 November failed in fourteen jobs.

Four of these were reachable in FreeSDN as shipped:

- Caddy, the default web edge, forwarded hop-by-hop headers to the backend
  when it proxied `/api` (CVE-2026-55458).
- Any client could crash Caddy by sending a request body over the 50 MB limit
  while the response was being written (CVE-2026-97054, fixed in Go 1.27.4).
- A crafted compressed frame could crash Caddy and the NetBird client through
  `klauspost/compress` (CVE-2026-116591).
- FFmpeg 9.0.2 followed RTSP redirects without a limit (CVE-2026-107696). It
  was accepted in 26.10.4 for 14 days, waiting for an FFmpeg release that has
  still not appeared. It is now fixed in FreeSDN's own build.

PgBouncer, in the optional `pooling` profile, also had two flaws an
unauthenticated client could use to crash it or stall it.

### Security

- **Caddy edge** (the frontend image) 2.11.4 to 2.11.9.
  - CVE-2026-55458 (GHSA-8qx7-j2v2-x6q5): headers named in `Connection` were
    passed through instead of being removed, so a client could send hop-by-hop
    headers to the backend. Caddy proxies `/api` and WebSockets to the API
    container, so this was reachable.
  - `klauspost/compress` 1.20.0 to 1.20.3 (CVE-2026-116591, a panic on
    two-block frames). govulncheck found it called in Caddy and in the NetBird
    client. It is also updated in Tailscale, rclone and the redis exporter.
  - `go-jose` v4 4.1.4 to 4.1.9 (CVE-2026-116587, CPU exhaustion on crafted RSA
    keys in a JWK). Caddy's `caddypki` module also links go-jose **v3**, through
    smallstep, and no v3 release carries the fix. govulncheck finds no call to
    the affected code, and FreeSDN's Caddyfile runs with `admin off` and
    without the ACME server or PKI app, so it is reviewed rather than fixed. The
    review is in `security/image-cve-review.toml` and expires on 31 December.
    The repository scan, which reads `.trivyignore`, carries the same entry
    with the same expiry; it is that file's only suppression.
- **Go 1.27.4** for every Go component, from 1.27.3.
  - CVE-2026-97054 (GO-2026-6859): when a request body passed the limit set
    with `MaxBytesReader`, the HTTP/1 server set `Connection: close` without
    locking, racing the handler writing its own headers, and the process could
    crash. FreeSDN's Caddyfile caps request bodies at 50 MB through
    `request_body`, and `reverse_proxy` reads the body while it writes the
    response, so any client could crash the web edge.
  - Eleven toolchain fixes (CVE-2026-97033 to -97043) for flag and directive
    injection through cgo, `.syso` files and linker input, each of which could
    run code while untrusted source was being built. Every FreeSDN Go build
    runs with `CGO_ENABLED=0` from checksum-pinned sources, so these are
    defence in depth.

  Go 1.27.4 and its official `golang:1.27.4-alpine3.24` image were adopted
  about a day after release, inside the 72-hour waiting period the project
  applies to everything else. That waiting period guards against hijacked
  packages in public registries; the Go toolchain comes from the Go team, and
  this crash is reachable by any client.
- **Go libraries.** `golang.org/x/net` moves to 0.62.0 (CVE-2026-78661 and
  CVE-2026-97045, both in `x/net/html`) in every Go component that links it.
  govulncheck shows that none of them calls the affected code.
- **CPython 3.14.10** for the backend, go2rtc and backup-metrics images.
  - CVE-2026-115557: `ssl` now rejects certificate chains signed with
    compromised eMudhra intermediate keys. Every adapter connection uses `ssl`.
  - CVE-2026-114583: the tarfile `tar` filter now rejects a link that resolves
    to the extraction directory.
  - A cookiejar fix for cookies with a negative version.

  The tarfile, tempfile and shutil fixes FreeSDN had backported to 3.14.8 are in
  3.14.10 itself, byte for byte, so they were removed. The POP3 control-character
  fix (CVE-2025-15367) is still not in any 3.14 release and is still applied at
  build time.
- **FFmpeg 9.0.2** now carries FFmpeg's own fixes for ten of the eleven
  advisories published against it. No FFmpeg release contains them yet.
  - The five known at 26.10.4: CVE-2026-107696 (RTSP redirect loop), -107675
    (libssh host key not verified), -107676 (HDR10+ metadata), -107677 (DASH
    infinite loop) and -107678 (encryption-info stack exhaustion).
  - Five published since, in which a crafted file could leak memory into the
    decoded picture: the G2M, PCX, Sun Raster, CDXL and Huffyuv decoders
    (CVE-2026-120243 to -120247).

  Each patch is the unmodified upstream commit, pinned by SHA-256 and listed in
  `source-lock.json`. The scanner matches by version and cannot see a patch, so
  it still reports all eleven. Each review entry records the commit that fixes
  it. The eleventh, CVE-2026-120210, is a path traversal in the IMF demuxer.
  Its fix is not merged upstream yet. It is reviewed as unreachable: FreeSDN
  only ever gives FFmpeg `rtsp://` and `rtsps://` URLs, and those are opened by
  the RTSP demuxer.
- **Python runtime dependencies.**
  - `tornado` 6.5.10 to 6.6 (CVE-2026-115927, CVE-2026-116577: a chunked body
    or folded headers could block the server; CVE-2026-116578: an open redirect
    in `RedirectHandler`). Tornado serves the Flower task monitor, which runs
    only in the optional `monitoring` profile and publishes no port.
  - `pyasn1` 0.6.4 to 0.6.5 (CVE-2026-119194 to -119197, CPU exhaustion
    decoding crafted ASN.1).
  - `dnspython` 2.8.0 to 2.9.2 (CVE-2026-114605, CPU exhaustion decompressing a
    crafted DNS name).
  - pip-audit reports no known vulnerabilities in the new lock. It reported 16
    in the old one, 8 of them in development-only packages.
- **Valkey** 9.1.2 to 9.1.3 (GHSA-f4q9-j22m-xqq9, a heap overflow in
  cluster-mode Pub/Sub). FreeSDN does not run Valkey in cluster mode; the update
  is taken anyway.
- **PgBouncer** 1.25.2 to 1.26.1, in the optional `pooling` profile.
  - CVE-2026-19888: an unauthenticated client could crash PgBouncer by leaving
    the nonce out of the SCRAM client-final message.
  - CVE-2026-107349: an unauthenticated client could make it spin on one CPU
    core and stop serving.
  - CVE-2026-107348 and CVE-2026-6668: integer overflows in buffer growth.
  - CVE-2026-107350: a second StartupMessage during SCRAM authentication.
  - CVE-2026-6669: an unbounded SCRAM iteration count from the server.

  FreeSDN uses SCRAM through PgBouncer, so the first two were reachable from
  any container on the compose network. 1.26.0 removed online restart (`-R`)
  and `SUSPEND`, which FreeSDN never used. Migrations were run through 1.26.1 to
  check that the backend still connects.
- **Database images.** 14 Kerberos and 3 SQLite advisories have no fixed Debian
  package. Each is reviewed in `security/image-cve-review.toml` as unreachable,
  and the reviews were checked inside the built images. The Kerberos flaws are
  in the KDC and kadmind servers. Neither is installed; the images carry only the
  client libraries, which PostgreSQL links but never uses, because
  authentication is scram-sha-256. The 17 Debian reviews from 26.10.3, due to
  expire on 30 November, were checked against the new images and renewed to
  31 December.
- **Other component updates:** Tailscale 1.104.5, NetBird 0.82.0, go2rtc 1.9.15,
  gosu 1.20, Prometheus 3.16.0, rclone 1.76.0 and redis_exporter 1.97.0.
- **Build tooling** (none of it runs in a shipped image):
  - Node 24.21.0 to 24.22.2, which includes the 24.22.1 security release (seven
    CVEs, among them TLS IP normalisation and brotli). npm is 12.2.2 in every
    build and CI job; it had been pinned to four different versions.
  - In the web interface's build and test tooling: `follow-redirects` 1.16.2
    (CVE-2026-116689), `glob`, `minimatch` and `qs`. None of them is in the
    browser bundle.
  - Development only: `pypdf` 6.21.4 (seven advisories) and `msgpack` 1.2.4.
  - CI scanners: Trivy 0.76.2, Grype 0.121.2 and govulncheck 1.9.0.

Apart from Go 1.27.4, every updated version had been public for at least 72
hours before it was adopted.

### Fixed

- **The hypervisor dashboard printed usage with every decimal digit**, for
  example "41.27272727272727%" for CPU. The stat cards now round to one decimal,
  as the usage bars beneath them already did.
- **The browser blocked one of the console's fonts.** The build inlined a small
  JetBrains Mono subset as a `data:` URI, which the console's own
  Content-Security-Policy (`font-src 'self'`) refuses, so those characters fell
  back to another font and the browser logged a policy violation. Fonts now
  always ship as files.
- **Demo build only: camera tiles showed no snapshot.** The demo's placeholder
  image URL had no query string, so the cache-buster the camera pages append
  produced a path that does not exist. Installed systems were not affected:
  their snapshot URLs always carry a token query.
- **The FFmpeg check failed every scan on 9 November, whatever the images
  contained.** It refused a Grype vulnerability database older than 24 hours.
  Grype publishes one a day and had skipped a day, so the newest database
  available was 33 hours old. The limit is now 48 hours, which tolerates one
  missed day and still refuses a database more than a day out of date.
- **The HA standby database ran without `no-new-privileges`.** The image
  reviews for the database images rely on that option, under which the kernel
  ignores SUID, and the primary had it. The standby now has it too.
- **License notices for the compiled Go components were out of date.** The
  `NOTICE` shipped with each of the nine Go binaries listed the dependency
  versions of an earlier build, and redis_exporter's listed none. Each is now
  generated from the binary's own build information, with every module's
  checksum checked against it. Each covers the license and notice files of
  every compiled module, including those in subdirectories.
- **The third-party license lists for the backend and the web interface were
  out of date.** They still described the 22 September locks: the backend list
  gave versions from before 26.10.3 and omitted `ldap3`. Both now match the
  current locks. Rows for packages whose version did not change are unchanged.

### Changed

- Frontend dependencies updated within their current major versions, among them
  React 19.3.1, Radix UI, TanStack Query and Table, i18next, react-hook-form and
  `@hookform/resolvers` 6. Every new version was published at least 72 hours
  before it was adopted. TypeScript stays on 6.0 until typescript-eslint
  supports 7.

### Upgrading

Rebuild the images and recreate the containers. No configuration changes are
needed. PgBouncer 1.26 removed online restart (`-R`) and the `SUSPEND` command;
FreeSDN never used either. From a version older than 26.10.4, follow the
26.10.4 notes first: Lite and Pro need a higher Valkey memory limit in the saved
env file.

## [26.10.4] - 2026-10-27 - What 26.10.3's checks were still red on

26.10.3 shipped with two checks failing and one that never finished, all on
the release commit itself. This release exists to clear them, and it was
proved green on GitHub's own runners, on the exact commit, before it was
published.

### Changed

- **Source-built FFmpeg findings are now reviewed the same way as image
  findings.** The backend and go2rtc images compile FFmpeg 9.0.2 from source,
  and five advisories were published against it after 26.10.3 shipped
  (CVE-2026-107696, high; CVE-2026-107675, -107676, -107677, -107678, medium).
  FFmpeg has not released a fix. The check that scans this component accepted
  no findings at all, so it could not pass until upstream did. It now follows
  the policy introduced in 26.10.3: a finding with a fix always fails, and one
  without a fix needs a written, expiring review in
  `security/image-cve-review.toml`. Without that file the check is as strict as
  before.

  One of the five is reachable in practice, and its review says so:
  **CVE-2026-107696** makes FFmpeg follow RTSP redirects without a limit. A
  malicious camera, or anyone able to tamper with unencrypted RTSP traffic on
  that network, can make one FFmpeg process loop. Short probes are stopped by
  their timeouts; a live-view transcode keeps spinning until the viewing session
  ends. The impact is CPU load, not code execution. It is accepted for 14 days
  only, so it is reviewed again as soon as FFmpeg 9.0.3 is available. The other
  four need inputs FreeSDN does not produce (an `sftp://` stream, a DASH
  manifest, HDR10+ metadata output, or a crafted encrypted MP4).

### Fixed

- **A TrueNAS backup download could fail after 5 seconds with "TrueNAS backup
  transfer failed; verify the destination and retry".** The process that fetches
  the archive used a WebSocket client that reads the appliance's control channel
  on a background thread while the main thread writes to it, and OpenSSL does not
  allow both at once on one connection. When the appliance's TLS session tickets
  arrived during the first request, that request was lost. Under load this
  happened to 4 of 2,400 transfers, and retrying succeeded. The control channel
  now runs on a single thread, as the TrueNAS adapter's already does. What is
  sent, checked and refused is unchanged.
- **The backend and go2rtc images could fail to build when ffmpeg.org dropped
  the connection.** Both build FFmpeg from source downloaded from ffmpeg.org,
  and curl's `--retry` covers timeouts and some HTTP errors but not a reset
  connection or a failed DNS lookup. 5 of 55 backend image builds in this
  repository's CI failed that way, including the first run of this release on
  main. The download, and the scanner download in CI, now retry any error, up
  to 5 times 10 seconds apart. The archive is still checked against its recorded
  SHA-256 and FFmpeg's signature before it is used.
- **The full backend test suite in public CI was cancelled, not failed.** A
  weekly scheduled run started six hours late, shared a concurrency group with
  the release run, and cancelled it after 149 minutes. Scheduled and push runs
  no longer cancel each other.
- **The public backend test suite could not pass, whatever the code did.** Once
  it ran to completion it finished with 572 failures, and 564 of them came from
  seventeen plugin and marketplace test files that read the plugin registry's
  published archives as fixtures. The registry is a separate project that is not
  part of this repository, so here those tests could only fail. They are no
  longer shipped in this repository and keep running in the project's own
  release checks. Two tests that check development-only paths now run only where
  those paths exist.
- **One more VoIP site-access test failed, and its counterpart passed without
  testing anything,** for the same reason as the two fixed in 26.10.3. Every
  test covering those lookups was found and corrected, rather than the next one
  waiting to surface; disabling the access check now fails exactly the three
  rejection tests.
- The 26.10.3 notes said the database-image review covered 16 advisories; it is
  17.
- **Valkey could be killed for running out of memory on the Lite and Pro
  tiers.** A persistence fork under write pressure (an AOF rewrite or an RDB
  snapshot) needs memory well beyond Valkey's own data budget: allocator
  fragmentation roughly doubled its real footprint, and the fork's
  copy-on-write and write cache came on top. The check that pressure-tests
  these limits was OOM-killed in 8 of 28 recorded runs on Lite (256 MiB) and in
  5 of about 20 on Pro (768 MiB). Max, with the same Valkey configuration and
  1 GiB, never was. The Valkey container limit is now 384 MiB on Lite and 1 GiB
  on Pro; the data budgets (64 MiB and 256 MiB) are unchanged. A container limit
  is a ceiling, not a reservation, so this uses no extra memory in normal
  operation. The documentation also still gave Lite's data budget as 96 MiB; it
  is 64 MiB.
- **Backend tests failed in public CI because the test process had been running
  for hours.** The whole suite ran as one process for almost five hours, and its
  heap kept growing: a full garbage collection took under 1.4 seconds early in the
  run and about 3 seconds by the end. When one landed inside a test's short timing
  window, that test failed: a different one or two tests, out of more than 20,000,
  in each of two qualification runs of this release. The suite now runs as 8
  parts of about equal running time, each a contiguous slice of the usual order
  in its own process, and the Backend check passes only when the 8 parts together ran every collected test
  exactly once with none failing. Garbage collection itself is unchanged. 47 waits
  that only guard against a test hanging now allow 30 seconds, and one test sets
  its own download deadline to 6 seconds instead of 2. Timing bounds that state a
  product promise, such as refusing promptly instead of waiting on a lock, are
  unchanged.
- **A legacy release-storage test failed when the machine was fast enough.** It
  changed a file within the same kernel clock tick as its own setup, and a change
  check based on file timestamps cannot see that. Its fixture now dates the
  release a minute back, as a real release would be.

### Upgrading

Apart from the TrueNAS download fix, no application code changed since 26.10.3,
and that fix needs nothing from you. One setting does change, and merging
the new env example does not update your saved env file: on **Lite**, set
`REDIS_MEM_LIMIT=384M`; on **Pro**, set `REDIS_MEM_LIMIT=1G`. Then recreate the
Valkey container with your usual `docker compose ... up -d`. Max is unchanged.

## [26.10.3] - 2026-10-26 - Security maintenance

The first of the monthly security releases. In the two weeks after 26.10.2,
GitHub raised 108 dependency advisories against the published source, 9 of them
critical, and every image check in CI turned red. They came down to 21 packages,
one Go toolchain patch and one Go library. None was in FreeSDN's own code.

This release also fixes two reasons the 26.10.2 commit showed a failing status
that had nothing to do with vulnerabilities, and changes how image findings are
gated so that a red mark means something can be done about it.

### Security

- **Python runtime dependencies.**
  - `uv` 0.12.23 to 0.13.5 (GHSA-hq85-5cpj-mr62, critical). FreeSDN runs uv at
    runtime to install plugin dependencies into isolated environments.
  - `certifi` 2026.7.22 to 2026.10.23 (GHSA-6q48-6c7w-9gw2, critical). This is
    the CA bundle behind every adapter's outbound TLS connection.
  - `aiohttp` 3.14.3 to 3.14.5 (eight advisories, high). The HTTP client used by
    the device adapters.
  - `Pillow` 12.3.0 to 13.0.0 (41 advisories, five critical). Pulled in by
    reportlab to render SLA report PDFs. FreeSDN does not decode untrusted images,
    so this was not reachable in practice, but the dependency floor is now the
    patched version. This is a major version; the SLA report path is covered by
    the test suite.
  - `opentelemetry-api` 1.44.0 to 1.45.1.
- **Go.** Every Go component FreeSDN builds from source moves from Go 1.27.2 to
  1.27.3 (CVE-2026-111943, standard library). That is ten binaries, including the
  `gosu` helper inside the PostgreSQL and LogDB images. `golang.org/x/net` moves to
  0.60.0 (CVE-2026-78669, HTTP/2) in Tailscale, go2rtc, postgres-exporter,
  Prometheus and rclone, and `go-chi/chi` to 5.4.0 (CVE-2026-114437) in rclone
  and the Caddy edge.
- **nginx** 1.30.5 to 1.30.6 (CVE-2026-15176, CVE-2026-93479, CVE-2026-97205, all
  high, in `ngx_http_core_module` and the `map` directive) for the optional nginx
  frontend and the HA load balancer, including the HA compose default. It stays
  on the stable branch; the 1.31 mainline update Dependabot proposes would be a
  channel change, not a patch. These advisories appeared after the other images
  had been fixed, and were caught by rescanning the images that had last passed.
- **Web interface.** `zod` 4.6.7. `follow-redirects` 1.16.1 is used by
  Node-side tooling only and is not in the browser bundle.
- **Development tooling** (not shipped in any image): vite 8.3.5, storybook
  10.6.3, happy-dom 21.0.4, pypdf 6.21.2, virtualenv 21.14.13, filelock 4.2.4.

Every updated version had been public for at least three days before it was
adopted.

### Fixed

- **The metrics profile could not be built from the 26.10.2 source.** The
  Prometheus image compiles its web UI from a reviewed, pinned lockfile and audits
  it during the build; new advisories against vite and sanitize-html made that
  audit fail, so `docker compose --profile metrics build` stopped. The lock now
  pins vite 6.4.5, sanitize-html 2.18.1 and vitest 4.1.12.
- **The backend test job in public CI had not run a single test since 26.10.2.**
  It invoked pytest in a way that could not import the project's own test plugin
  and stopped before the first test. The product was unaffected; the published
  red status was this, not a test failure.

  Running the suite as a GitHub runner sees it then exposed tests that had never
  run in public CI. None indicated a product defect, and none was caused by this
  release's dependency updates (each was checked against the 26.10.2 versions):
  - The credential network tests need an owned private network interface that the
    runner's hostname resolves to. CI now sets that up explicitly instead of
    relying on the runner's defaults.
  - Two VoIP site-access rejection tests failed against mocks that no longer
    matched how the lookup reads its result; worse, the matching acceptance tests
    were passing without testing anything. They now check real values, and
    disabling the access check makes exactly the rejection tests fail.
  - The TrueNAS login fallback added in 26.10.2 (try the stored secret as an API
    key, then as a password) had no test, and an older test still asserted the
    previous order. It is now covered.
  - A test pinning the CI image-scan layout still expected the redis exporter to
    be pulled from upstream; it has been built from source for some time.
- **The live demo reported an old version** in Settings > About. Its version is
  now derived from the release instead of written into the demo by hand.

### Changed

- **Image vulnerability gate.** CI still scans every image with nothing
  suppressed and keeps the complete list. What fails the build is now:
  - any HIGH or CRITICAL finding that has a fix available, always; and
  - any HIGH or CRITICAL finding with no fix available that is not listed in
    `security/image-cve-review.toml` with a written reason and a review date at
    most 62 days away.

  Previously every finding failed the build, including ones the upstream
  distribution has not fixed. The PostgreSQL and LogDB images run on Debian 13,
  which currently carries 62 such findings, so those checks could never pass
  however current the images were. Each of the 17 underlying advisories is now
  reviewed against how FreeSDN runs the databases (no published ports,
  `no-new-privileges` on every database service, no use of PostgreSQL's XML
  functions). A finding becomes a failure again the moment a fix is published,
  or when its review expires. Every finding is now printed in the CI log.

### Known, not fixed

- NetBird's `pion/dtls` (CVE-2026-26014) and `pion/stun` (CVE-2026-54909)
  advisories have no upstream fix.
- 62 HIGH/CRITICAL findings in the Debian base of the PostgreSQL and LogDB
  images have no Debian fix; they are listed and reasoned in
  `security/image-cve-review.toml`.

### Upgrading

Pull and rebuild every image (`docker compose build --pull`), then restart. There
are no database migrations and no configuration changes.

## [26.10.2] - 2026-10-12 - A controller that imported nothing, quietly

Every fix here was found by running v26.10.1 against real hardware - a TP-Link
Omada controller, a UniFi gateway, an OPNsense firewall, a Hikvision NVR, Proxmox
and TrueNAS - rather than by reading code. The first one had been silently
breaking device discovery for every controller type.

### Fixed

- **Device discovery crashed before contacting any device, for every controller
  type, without reporting it.** Publishing the "discovery started" event raised
  `TypeError: Object of type UUID is not JSON serializable`, so the task died and
  retried forever. Nothing surfaced it: the separate health check kept stamping the
  controller `connected` with a fresh last-sync time and an empty error field, so
  the UI showed a healthy, recently-synced controller that had never imported a
  single device. Only counting the devices revealed it. On the test fleet the
  device count went from 7 to 19 once fixed, including every access point and
  switch behind the Omada controller.
- **A newly created site did not appear when adding a device, hypervisor or NVR**
  for up to five minutes. The dialogs served a cached site list and, because they
  stay mounted, never refetched on reopen.
- **Asking a camera for its RTSP URL returned a server error for every device.**
  The device-type check read an attribute that is a plain string on any device
  loaded from the database.
- **The Omada Open API integration had never worked.** Its token, refresh, site-list
  and introspection calls all read a configuration field that does not exist, so
  each failed on its first line. The site list now returns real data.
- **Pointing an Omada-only endpoint at a controller of another vendor returned a
  server error** instead of saying so. It now answers with a message naming both
  the controller type and the operation, consistent with the rest of the API.
- **Asking an Omada controller for a feature its firmware does not implement
  returned a server error.** The controller answers such requests with an HTML page
  rather than JSON; that now surfaces as an upstream error naming the cause.
- **Three VPN endpoints took more than twelve seconds each whenever NetBird is not
  configured**, which is the default. The result of the failed check was never
  cached and each request re-ran it, so the VPN page appeared frozen. Repeat calls
  are now immediate.
- **Requesting an import session, recording, or camera analytics setting that does
  not exist returned a server error** instead of "not found", and camera errors
  reported only what had failed rather than why.
- **Tailscale could not start inside the API container**, whose filesystem is
  read-only by design, so the sidecar state and socket had nowhere to go.
- **Discovered devices could be recorded with a status the rest of the product does
  not understand.** Adapters report health words such as `ok` and `warning`; those
  were stored verbatim into a field that expects reachability, so a healthy
  appliance counted as offline in every per-controller total.
- **Firmware showed as unavailable for devices whose version had already been
  collected**, and Proxmox node versions were never stored at all, because the code
  path that writes to the database did not gather what the live view does.
- **TrueNAS synchronisation failed while its own controller page reported a
  successful connection.** Credential assembly existed in three places that had
  drifted apart; TrueNAS authenticates with an API key and only one of them passed
  it.
- **Camera detail pages could be opened with an invalid address** from a dialog that
  passed an event object where an identifier was expected.
- **A VoIP discovery scan failed** when more than one provisioning record matched.
- **Pages could fail to load after an upgrade** until a manual refresh, because the
  browser held an asset reference the new release no longer serves.
- **Pressing Disable did nothing for a module nobody had explicitly enabled** -
  which is most of them, and exactly the ones serving traffic. The call found no
  stored record, returned "module not found" for the organization, and wrote
  nothing, so the toggle still misreported; it had only changed which modules it
  misreported. Disabling now records the decision.
- **TrueNAS write support was under-reported in the product for two months.** The
  maturity badge read "mock tested - no real-device write validated yet" while
  the published 26.08.4 notes stated, correctly, that the storage write path had
  been validated end to end against a real appliance. The badge's note predated
  the backup-destination write path and was simply stale. It now reads
  **partial**, not live-validated: the honesty ratchet requires a recorded
  device cassette for that claim and none is in the tree. Under-selling is still
  a defect when the maturity labels are the one thing the project asks you to
  trust.

### Added

- **Disabling a module now actually closes its endpoints.** Until this release
  the Settings > Modules toggle hid the navigation and nothing else: every route
  of a "disabled" module stayed callable by anyone with valid credentials. The
  registry had a `require_enabled` helper written for exactly this job with no
  callers, route registration mounted every discovered module with no dependency,
  and a comment in the frontend asserted the opposite ("the backend enforces real
  module access"). The gate is now applied where routes are registered, so an
  endpoint added later cannot miss it.

  One limit, stated plainly because it decides whether you can rely on this:
  only an **explicit** "off" refuses. An organization that has never recorded a
  choice for a module is still served, because treating a missing record as
  "disabled" would lock such an organization out of the entire product - for
  instance one created through the API, or one that skipped the setup wizard's
  module step. Making absence mean denial needs a data migration first and is a
  separate change.
- **AI provider model lists now come from the provider, using your own API key.**
  Which models a key may call depends on the account, so a list compiled at build
  time is wrong for somebody by definition: it offered models a key cannot use and
  hid ones it can. The settings page says whether a list came from your account or
  from the built-in fallback, and refreshes when a key changes. The fallback list
  itself was also out of date.

### Changed

- `.env.example` documented four settings nothing reads (`DOMAIN`,
  `LETSENCRYPT_EMAIL`, `FRONTEND_HTTP_PORT`, `FRONTEND_HTTPS_PORT`) and omitted the
  ones that actually drive TLS and ports (`CADDY_SITE_ADDRESS`, `CADDY_ACME_EMAIL`,
  `EDGE_HTTP_PORT`, `EDGE_HTTPS_PORT`). Following it to enable Let's Encrypt changed
  nothing. It now describes the real settings, including why browsing `:8080`
  redirects to a port that is not published.
- The `metrics` profile is included in the Max tier preset. It was absent, so an
  enterprise install evaluated no alert rules at all.
- `SECURITY.md` named a specific version in prose and had drifted a release behind.
  It now points at the version file.

### Release engineering

- **The `metrics` profile could not be built from a published release.** The
  vendored Prometheus UI lockfile - which carries a critical `handlebars` pin - was
  copied into the release tree and then silently dropped by a blanket
  `pnpm-lock.yaml` ignore rule, so it never reached the published repository. Every
  existing gate stayed green, because none of them compared what the release copied
  against what it committed. One now does, and the release fails rather than
  publishing a tree that cannot build.
- The frontend lockfile's version metadata was left at `26.10.0` by the 26.10.1
  release and is corrected.
- The integration suite could not reach any of the ten modules; it now exercises
  the module surface, every module write endpoint's authentication, the module
  toggle against a running stack, and login against a real identity provider
  including OIDC callback and multi-factor with recovery codes. A MikroTik test
  appliance that will not boot is now a skip rather than 22 errors.

Unchanged, and still stated plainly: one owner and developer, no commercial support
contract, no SLA, no third-party security audit or compliance certification, Linux
amd64 only with ARM64 unqualified, the HA overlay providing single-host service
failover rather than host-loss protection, asynchronous replication able to lose
acknowledged writes, Proxmox SDN apply blocked, and no adapter claiming
live-validated writes.

## [26.10.1] - 2026-10-09 - Documentation corrected after publication

26.10.0 published with documentation that still described it as unreleased.
There are no application changes in this release.

### Fixed

- `README.md` opened with "Development target: 26.10.0 (unreleased)" on a
  repository that already carried the v26.10.0 tag and release. It now states
  the current release and the gates every release has to clear.
- `SECURITY.md` said a version in source does not mean a public release or its
  images have been qualified. Both had been.
- The support boundary, installation acceptance and upgrade documents described
  the release as a "prepared candidate" and the project as "Early Access".
  `docker/RELEASE-SUPPORT` is retitled from PUBLIC CANDIDATE SUPPORT BOUNDARY.
- Upgrade and quickstart guidance told readers not to invent a tag for the
  prepared candidate. v26.10.0 exists, so the guidance is now the useful one:
  install from a published release tag rather than the default branch.

Unchanged, and still stated plainly in the same documents: one owner and
developer, no commercial support contract, no SLA, no third-party security
audit or compliance certification, Linux amd64 only with ARM64 unqualified, the
HA overlay providing single-host service failover rather than host-loss
protection, asynchronous replication able to lose acknowledged writes, Proxmox
SDN apply blocked, and no adapter claiming live-validated writes.

## [26.10.0] - 2026-10-09 - Guards that did not guard

This release brings together the recovered and reconciled FreeSDN work and the
subsequent qualification fixes. It focuses on authorization, audit integrity,
recovery, dependency security and operational reliability. It is not a claim of
independent certification: there is no third-party security audit, no compliance
attestation and no commercial support contract.

### Release preparation

- Align the backend runtime/package version, frontend package/lock metadata and
  demo version with `26.10.0`. Companion packages retain independent versions.
- Carry the qualified flat repository layout and its preserved recovery and
  qualification evidence onto the private development `main` branch.
- Retain authorization and concurrent-operation fixes, migration and audit
  integrity work, encrypted backup/restore safeguards, queue/restart handling,
  dependency/native-library findings review and more reliable test fixtures.
- The preceding `26.09.1` source qualification completed its actionable internal
  campaign within documented limits. Those observations remain attached to their
  original source and artifact identities; they are not a full `26.10.0` pass.
- Before publication, qualify the new version's artifacts and public exports,
  execute current hosted CI, resolve applicable provider/platform and operational
  acceptance gaps, and bind the reviewed bytes to release signatures and tags.
  See [the support boundary](docker/RELEASE-SUPPORT) for deployment limitations.

### Gateway firmware, system identity and monitor availability — 2026-09-26

- Read documented OPNsense system identity/time and structured firmware product metadata. Distinguish unchecked update availability from a checked negative result; do not infer updates from reboot requirements or invent latest versions.
- Join validated gateway status with complete routing configuration for interface/default flags. Interpret machine states independently of translated labels; raw `none` with measurements means no active monitor alarm, while absent measurements remain unmonitored. Preserve measured zero and reject malformed values.
- Return explicit unavailable/unsupported errors for live firmware and health. Firmware reads no longer use the five-minute application cache; each request rechecks scope and contacts the adapter. Packages/plugins keep their existing cache policy.
- Add independent loading/error/retry states and suppress stale firmware/health data during refresh. Show unknown readings and neutral pending/unmonitored badges; retain sync settings separately.
- These read-only contracts and synthetic fixtures do not establish acceptance on installed firmware, long-duration operation or enterprise readiness. See `docker/GATEWAY-SYSTEM-HEALTH-READS`.

### Gateway summaries and complete inventory reads — 2026-09-26

- Use OPNsense diagnostic identity/time endpoints, nested firmware metadata and complete interface/routing inventories for the device summary. Select the active default gateway explicitly; report the firewall interface address separately from its upstream router.
- Count unknown interface states separately. Preserve absent measurements, unchecked firmware status and uncollected counters as unknown; display measured zero correctly and avoid inventing the missing half of a service or VPN counter.
- Require complete HAProxy and VPN inventories with valid identities and explicit flags. Validate selected HAProxy public text fields and use the documented IPsec SAD/SPD endpoints. Mask VPN secret fields at the adapter boundary.
- Preserve cancellation, generic failures and read-only behavior. Exact firmware/hardware acceptance and the separate firmware, gateway-health and system-information screens still need qualification. See `docker/GATEWAY-SUMMARY-INVENTORIES`.

### Gateway plugin read contracts — 2026-09-26

- Use Telegraf general/output, CrowdSec search and Diagnostics NetFlow endpoints from reviewed upstream definitions. Normalize Squid nested settings, Monit booleans and selected Tailscale/NetFlow options.
- Reject unknown service states and missing or inconsistent required payloads. Preserve cancellation and safe error responses; no device writes are introduced.
- Keep CrowdSec windows bounded at 50 records with explicit totals and truncation, and validate that metadata in the API and browser. Label the decision origin as its source.
- Support InfluxDB v2 endpoint display and omit URL user info, query and fragment data. Keep installed-firmware acceptance, managed gateway backup durability and enterprise readiness as separate gates.

### Gateway aggregate status availability — 2026-09-26

- Require all component reads for OPNsense VPN, device summary, Tailscale, HAProxy, proxy, CrowdSec, Monit, Telegraf and NetFlow aggregates. Preserve cancellation and avoid provider error details in these aggregate failure paths.
- Return safe unavailable/unsupported errors for the twelve selected live-read routes; validate normalized counts, fields and admitted gateway identity. Preserve the separate OpenWrt device-summary contract.
- Render loading, unavailable and explicit retry states; hide stale status during refresh and failures. Correct Monit, Telegraf, NetFlow and CrowdSec field mapping. Keep VPN secret redaction closed at the recursion limit and for structured secret values.
- Keep successful firmware payload validation, device acceptance and enterprise readiness as separate gates. See `docker/GATEWAY-AGGREGATE-READS` for the exact read-only scope.

### Gateway trust-store and ACME inventory correctness — 2026-09-26

- Refuse unsupported, failed, malformed and partial trust/ACME reads instead of reporting successful empty inventories. Preserve gateway admission, identity and safe diagnostics.
- Correct OPNsense ACME search actions and nested settings, normalize both option fields, and count only configured CRLs. Require complete component results and preserve cancellation. No certificate or gateway writes are introduced.
- Show explicit unavailable states and retries, hide stale counts during refresh, validate overview identity/counts, and describe ACME badges as configuration state rather than operational health. See `docker/TRUST-ACME-INVENTORY-READS` for contracts and hardware-acceptance limits.

### Gateway certificate inventory and expiry availability — 2026-09-26

- Use the concrete certificate-inventory adapter method. Return explicit 501/502
  for unsupported, unavailable, malformed or incomplete reads instead of a
  successful empty inventory. Keep existing scope checks and safe diagnostics.
- Validate OPNsense Trust search metadata and preserve public certificate fields.
  Support Unix expiry timestamps and common ISO/UTC formats; count missing or
  invalid expiry dates as unknown and requiring attention.
- Show unavailable, empty and unknown states in the dashboard. Hide cached health
  while refreshing and after failure, bind responses to the selected gateway,
  and retry explicitly. Include English, Spanish and Chinese translations.
- Add 102 backend and 25 frontend regressions/controls. See
  `docker/CERTIFICATE-INVENTORY-READS` for read-only scope and hardware limits.

### Notification verification binding after concurrent configuration changes — 2026-09-26

- Store provider verification and test-send metadata only if the current owner
  and configuration still match the values actually tested. Concurrent edits or
  deletion cannot certify a new configuration or receive stale probe errors.
- Keep management writes independent of slow transport I/O. Stale verification
  returns a retry message; a completed test send retains its actual outcome
  without marking a changed provider verified.
- Add 20 real PostgreSQL regressions covering success/failure, configuration
  replacement, owner changes, deletion and unchanged controls. Synthetic
  transports exercise concurrency without external notifications.

### Notification provider default ownership and concurrent edits — 2026-09-26

- Keep default notification-provider promotion within the record's actual owner
  and channel, including the separate platform group. Preserve administrative
  lookup semantics without clearing unrelated organizations' defaults.
- Serialize provider management through commit/rollback and reload current state
  before edits, preventing duplicate defaults and stale metadata edits from
  restoring old secrets. Preserve encryption and masked API responses.
- Add real PostgreSQL concurrency, scope, secret-merge and rollback regressions.
  See `docker/NOTIFICATION-PROVIDER-SCOPE` for independent-writer and delivery limits.

### Gateway log availability and translation parity — 2026-09-26

- Keep unavailable gateway log reads distinct from successful empty responses.
  Hide cached rows during refresh and after errors, verify gateway/vendor identity
  and render only validated text/number fields. Provide retries for the selected
  log source and display the OPNsense timestamp consistently.
- Complete sixteen missing Spanish/Chinese translation keys for health coverage,
  gateway certificate warnings, backup comparisons and manual OpenVPN profiles.
  Preserve the existing translation checker and all interpolation placeholders.
- Keep this page's REST read behavior separate from the live SSE endpoint. These
  frontend checks do not establish live device, continuous freshness or production
  release acceptance.

### Gateway log delivery and streaming authorization — 2026-09-25

- Return normalized system/firewall log arrays to the dashboard and reject
  failed or malformed vendor responses with a generic 502 instead of empty success.
- Use bounded OPNsense POST log queries; retain read-only protection for log-clear
  actions, including read-like suffixes after the clear action.
- Revalidate the original stream credential, current permissions/site grants and
  active gateway authority before polling and after device I/O. Close the stream
  on revocation, expiry, reassignment or unavailable authority; release database
  sessions between polls and fix delivery from the actual service log envelope.
- Keep streaming explicitly best-effort with bounded duplicate suppression; no
  durable cursor, hardware certification or release-readiness guarantee is added.

### Bounded event-retention qualification — 2026-09-23

- Replace the event cleanup task's unbounded DELETE with independently committed,
  materialized batches of at most 1,000 rows and bounded work per run. Preserve the
  full Timescale primary key and skip locked rows without claiming completion.
- Reject invalid retention inputs; preserve the existing 90-day row cleanup and
  separate 180-day chunk retention policies. Expose incomplete backlog results
  and warnings instead of an unbounded catch-up pass.
- Add an isolated real Timescale acceptance tool and operator runbook. Production
  capacity, whole-platform retention and sustained soak remain separate gates.

### Qualification and hardening passes, September 2026

- Commit fresh schema creation and its Alembic revision in one PostgreSQL transaction. Exceptions or process termination before commit no longer leave an unversioned partial installation that blocks safe retry. Keep the existing incremental/autocommit migration path and refusal of ambiguous restores. Add eight real PostgreSQL startup cases, including six fault-injection cases with normal retries and two successful-startup controls; see `docker/MIGRATION-STARTUP-SAFETY`.

- Refuse startup migration when existing database relations lack migration metadata, or the recorded revision is empty, ambiguous or unknown. Preserve the schema and data instead of stamping an incomplete restore as current or guessing a legacy baseline. Recognized incremental upgrades and dedicated fresh databases remain supported. This changes handling of unknown historical revisions; see `docker/MIGRATION-STARTUP-SAFETY`. Add 27 real PostgreSQL regression/control cases and clarify coordinated database, file, authentication and queue recovery in the offline README.

- Serialize credential management writes per organization and reload each credential before update/delete so concurrent requests cannot leave duplicate defaults or mutate a credential through a stale site binding. Refuse ownerless creation explicitly. Preserve separate organizations, existing duplicate-repair policy and encrypted secrets. Independent restore jobs and direct SQL remain outside this API guarantee. See `docker/CREDENTIAL-DEFAULT-SCOPE`.

- Align the sample Hypervisor cluster and fleet responses with current controller identity, observation freshness, metric coverage, node filesystem capacity and visible HA service fields. Refresh sample timestamps on every demo request; keep the production dashboard validation unchanged.

- Load demo data on demand behind a synchronously installed isolated request adapter, preserving the existing read-only demo behavior and refusing network fallback on load failure. Keep shared identity and camera snapshot helpers separate from the large sample dataset so the demo passes the unchanged initial bundle budget.
- Keep gateway tombstone predicates explicit at each query, while preserving shared parent and site-grant authority. The soft-delete checker and its baseline are unchanged.

- Prepare candidate version `26.09.1` across backend, frontend and demo metadata without reusing the existing public `v26.09.0` tag. Supply the public backend README declared by Python packaging and require `poetry check --lock` during the container build. This version change does not mark the candidate as published or enterprise-qualified.

- Validate current active organization/site destinations for gateway creation and edits, holding PostgreSQL parent locks until commit. Refresh and lock gateways before local updates, reject invalid destinations with a fixed 404, and preserve existing site-grant and null-site semantics. See `docker/GATEWAY-ASSIGNMENT-AUTHORITY` for scope and limits.

- Require current active organization/site ownership for gateway lookup, cache admission, lists and summary totals. Resolve site restrictions against the database and refresh selected gateway rows instead of trusting stale ORM state. Preserve existing unassigned-gateway and zero-explicit-grant behavior. See `docker/GATEWAY-PARENT-AUTHORITY` for scope and limits.

- Combine the reviewed OpenWrt configuration transport, dedicated export control, and gateway cache authorization fixes into one integrated shipping candidate. Preserve individual regression histories and require fresh complete runtime/security qualification. See `docker/INTEGRATED-RELEASE-QUALIFICATION`.

- Check tenant and site access before serving cached gateway firmware, packages, or plugins. Namespace these cache entries by organization so a transferred gateway does not reuse another tenant's inventory. See `docker/GATEWAY-CACHE-AUTHORITY` for regression coverage and limits.

- Add a permission-gated Download Config control to the dedicated OpenWrt gateway page, using the existing cancellable binary-download path. Preserve Sync and explain the separation between export and managed backups. See `docker/OPENWRT-EXPORT-UI` for validation scope and remaining device acceptance work.

- Export OpenWrt configuration through the LuCI session-authenticated CGI endpoint with streaming size limits, gzip integrity checks, a total deadline, no redirects and safe errors. Preserve explicit sysupgrade scope through the privileged API and browser download helper. See `docker/OPENWRT-CONFIG-TRANSPORT` for package requirements and remaining UI/hardware acceptance work.

- Refuse unsupported pfSense saved-backup creation before provider I/O; prevent false success and configuration/diagnostic disclosure. Remove unsupported create controls from the OPNsense/pfSense backup page while preserving separate history/export and confirmation controls. See `docker/BACKUP-CREATION-CAPABILITIES` for tested scope and remaining interoperability limits.

- Separate OpenWrt configuration export from unsupported saved-backup creation. Prevent archive content and provider errors from being returned through the narrower backup permission; retain privileged download controls. See `docker/OPENWRT-BACKUP-EXPORT` for the independently tested scope and remaining stock OpenWrt transport limitation.

- Wait for HLS coordinator startup within the existing request deadline and publish its private socket only after listening is ready. Preserve single dispatch and clean up interrupted election resources. See `docker/HLS-COORDINATOR-STARTUP`.
- Report unsupported OPNsense backup history creation and OpenWrt backup inventory explicitly, preserving configuration exports and existing access checks. See `docker/GATEWAY-BACKUP-CAPABILITIES` for remaining capability and durability limits.
- Combine the reviewed gateway, device, credential and backup changes into an integrated qualification snapshot after retaining the original HLS concurrency failure. No incomplete earlier VM run is counted as passed; see `docker/INTEGRATED-RELEASE-QUALIFICATION`.

- Correct OPNsense backup delete/revert action paths, validate bounded filenames, and require exact device confirmation before reporting success. Preserve read-only and single-dispatch policy; suppress arbitrary provider diagnostics in these adapter outcomes. See `docker/OPNSENSE-BACKUP-MUTATIONS` for remaining creation and hardware-restore limits.

- Distinguish unavailable gateway backup history from a valid empty list, hide stale row actions during refresh, invalidate stale restore/delete confirmations, and display normalized byte sizes. See `docker/GATEWAY-BACKUP-INVENTORY-UI` for the validated browser behavior and remaining device-write/restore limits.

- Correct the OPNsense backup inventory host selector and upstream metadata fields; reject failed or malformed inventories instead of reporting empty success. Return validated metadata only and remove raw gateway cleanup diagnostics. See `docker/GATEWAY-BACKUP-INVENTORY` for remaining hardware, UI and restore limitations.

- Refuse the legacy managed gateway backup trigger with an explicit 501 before device I/O: the former path discarded downloaded configuration while claiming success. Preserve existing admission controls and separate protected export/vendor operations. Managed artifact storage and restore remain unimplemented. See `docker/GATEWAY-BACKUP-TRIGGER`.

- Normalize bracketed IPv6 and IPv4-mapped literals before private-target security checks, and correctly bracket pinned IPv6 HTTP URLs. Qualify real IPv6/IPv4 TLS transport separately from controlled API URL-policy regressions. See `docker/CREDENTIAL-IPV6-TARGETS`.

- Preserve the requested hostname in TLS verification/SNI and HTTP Host while connecting only to the validated pinned private IP. Qualify real hostname certificates, virtual-host routing and rejection of IP-only certificates for hostname requests. See `docker/CREDENTIAL-HOSTNAME-IDENTITY`.

- Make stored-credential connectivity checks inspect HTTP headers without consuming response bodies, and share one elapsed transport deadline across HTTPS and explicitly enabled plaintext fallback. Qualify body closure and slow-response behavior with owned HTTP/TLS listeners. See `docker/CREDENTIAL-RESPONSE-BUDGET`.

- Prevent ambient proxy settings from diverting stored-credential HTTP checks while preserving private CA files/directories and existing certificate verification. Qualify routing with real target/proxy listeners and synthetic secrets. See `docker/CREDENTIAL-PROXY-ISOLATION`.

- Report stored-credential HTTP tests truthfully: 2xx means HTTP reachability, not verified authentication; redirects and HTTP errors fail the check without retrying plaintext. Show the actual diagnostic and limitations in the credentials UI. See `docker/CREDENTIAL-HTTP-OUTCOMES`.

- Enforce per-site write caps before creating, editing, deleting or testing stored credentials, including both sides of a site move. Preserve tenant visibility, administrator behavior and API-key permission ceilings. See `docker/CREDENTIAL-SITE-WRITE-CAPS`.

- Widen encrypted SNMP credential storage with a data-preserving migration. Accepted long/Unicode communities no longer fail writes, and unsafe downgrades refuse to truncate secrets. Cover legacy upgrades, concurrent downgrade checks and encrypted core vault/config restores. See `docker/CREDENTIAL-SNMP-STORAGE`.

- Reject explicit null for required credential update values before persistence, including JSON null options that previously broke later reads. Align vendor/username request limits with database columns and regenerate optional/non-null client types. See `docker/CREDENTIAL-INPUT-VALIDATION`.

- Limit credential default demotion to the owning organization and exact site/scope/vendor group. Preserve neighboring site defaults, handle moves of existing defaults, and validate super-admin destination sites against the credential owner. See `docker/CREDENTIAL-DEFAULT-SCOPE` for concurrency and historical-data limits.

- Reject explicit null for required device name/status flags with HTTP 422 validation instead of HTTP 500. Preserve omitted fields, false values and clearing nullable fields, and regenerate optional/non-null client types. See `docker/DEVICE-UPDATE-NULLABILITY`.

- Intersect explicit device IDs with the selected site when collecting core backups. A device list can no longer pull another site's devices into a site-labeled snapshot; preserve organization-wide and empty-list behavior. Validate encrypted archive contents and manifest counts; see `docker/BACKUP-DEVICE-SITE-SCOPE` for remaining scope limits.

- Make batch device commands return one safe outcome per unique device ID. Preserve accepted results through cleanup failures, propagate cancellation, distinguish unknown outcomes from policy refusal, and avoid leaking provider diagnostics or replaying duplicate IDs. See `docker/DEVICE-BATCH-OUTCOMES` for retry and hardware-verification limits.

- Use the shared controller builder for legacy device operations so Proxmox tokens/realms and Omada/TLS settings are consistent. Return a safe construction error for unusable stored secrets, preserve cancellation and adapter policy errors, and remove two decryption fallbacks. See `docker/DEVICE-CONTROLLER-BUILDER` for evidence and unsupported-operation limits.

- Enforce site permission caps before device deletion or controller actions, including each device in a mixed batch. Read-only or insufficient site grants cannot construct an adapter, invoke a command or mutate device state. Existing role scopes and confirmation gates remain in place; see `docker/DEVICE-ACTION-SITE-CAPS`.

- Enforce device-site write caps and saved-credential site visibility before applying a device edit. Denied PATCH requests leave every submitted field unchanged; organization-wide credentials and authorized administrative edits retain their existing behavior. See `docker/DEVICE-UPDATE-AUTHORITY` for the tested scope and limits.

- Keep users paired with explicit access grants in site-specific backups, preventing unrelated restricted accounts from restoring without their restrictions. Normalize mapped UUID fields at the core restore boundary so bulk restoration succeeds. See `docker/BACKUP-USER-SITE-SCOPE` for partial-snapshot behavior and qualification limits.

- Limit firewall gateway collection to the requested active site before reading credentials, and report vault secret inclusion accurately in the contributor manifest. Organization-wide behavior is preserved; other backup contributors require separate scope review. See `docker/FIREWALL-BACKUP-SCOPE`.

- Make gateway configuration export initiate an actual XML or decoded archive download, with bounded validation, safe filenames, duplicate suppression and cancellation on navigation. Replace misleading per-history-row download icons with one export action. See `docker/GATEWAY-BROWSER-DOWNLOAD` for scope and backup-storage limits.

- Reject failed, empty or malformed gateway configuration downloads with explicit safe errors. Preserve textual exports and deliver OpenWRT archive bytes through explicit base64 JSON encoding with a 16 MiB content bound. See `docker/GATEWAY-CONFIG-DELIVERY` for the download contract and backup/restore limitations.

- Stop treating unavailable gateway configuration comparisons as unchanged. Failed, unsupported or missing baseline data now produce explicit errors; the backup UI shows unavailable instead of a stale or empty success and offers a manual retry. Complete comparisons keep their existing diff behavior. See `docker/GATEWAY-CONFIG-COMPARISON` for vendor-history and backup-storage limits.

- Read OPNsense configuration downloads as bounded, validated XML and preserve the original document. Reject malformed or unsafe payloads with fixed adapter diagnostics that omit response contents and tracebacks. This export does not prove durable backup storage or live-state comparison; see `docker/OPNSENSE-CONFIG-DOWNLOAD`.

- Revalidate saved gateway resource scope and connection state before returning or persisting device-test results. Reject moved, inactive or deleted scope and stale connection revisions, locking the current gateway/organization/site only after device I/O until the result transaction ends. See `docker/GATEWAY-TEST-AUTHORITY` for caller-session and transaction limits.

- Return controlled gateway connection-test failures when adapter construction rejects invalid configuration, including contradictory HTTP/certificate-verification settings. Preserve cancellation, direct adapter refusal and cleanup ownership without exposing raw constructor diagnostics. See `docker/GATEWAY-CONSTRUCTION-FAILURES`.

- Preserve saved gateway vendor transport settings during connection tests, including explicit HTTPS selection on custom ports. Share a case-insensitive filter that protects stored destination, credentials, trust and existing write restrictions without rewriting saved settings. See `docker/GATEWAY-SAVED-TEST-POLICY`.

- Project saved and unsaved gateway connection-test messages to fixed success/failure categories, retaining recognized authentication/connectivity guidance. Stop logging raw test exceptions in the gateway service. Preserve already-withheld error fields, metadata behavior and service-owned cleanup. See `docker/GATEWAY-TEST-DIAGNOSTICS`.

- Release the adapter owned by each standalone gateway connection test on success, error, malformed result handling and cancellation. Ordinary disconnect failures retain the original outcome and a fixed service warning. Qualify actual TLS keepalive closure before probe fallback cleanup; preserve vendor shared-context behavior. See `docker/GATEWAY-TEST-LIFECYCLE`.

- Require HTTPS for verified OpenWRT and MikroTik gateway connections on custom ports, and refuse contradictory explicit HTTP plus certificate verification for MikroTik/pfSense before creating a transport. Preserve deliberate insecure legacy protocol selection without rewriting saved records. See `docker/GATEWAY-HTTPS-POLICY`.

- Default new firewall gateway API requests, service creation and ORM inserts to certificate verification. Preserve explicit opt-outs, saved connection choices and partial-update behavior; refresh the generated API contract. Normal HTTPS vendor-client certificate controls are qualified separately from still-open custom-port and standalone transport-lifecycle work. See `docker/GATEWAY-CERTIFICATE-DEFAULTS`.

- Enable TLS certificate verification by default in firewall gateway onboarding, expose a deliberate opt-out warning, clear credentials when creation closes the form, and hide obsolete connection-test results after edits or reopening. Existing saved gateways and direct API defaults are unchanged. See `docker/FIREWALL-ONBOARDING-TLS`.

- Align public security and adapter-maturity documentation with the sole-maintainer support policy, signed marketplace catalog, deployment exposure and documented limits; remove unsupported blanket security and response-time promises.

- Close failed or cancelled Proxmox logins, reject malformed authentication envelopes and clear stale connection state even when transport cleanup fails.

- Guard delayed controller onboarding checks with current active ownership and connection state; discard stale outcomes and release database transactions during device I/O.
- Reject undecryptable encrypted controller credentials in nine adapter helpers instead of forwarding ciphertext; preserve legacy plaintext and the existing ORM credential guards, with explicit API-token transport coverage.

- Report failed Proxmox node discovery honestly: reject unreadable or malformed inventories, record discovery failures without raw provider diagnostics, and skip deep sync after failure while preserving valid empty inventories.

- Isolate Proxmox connection cooldowns by credential, endpoint, trust and routing context; keep agent/custom-transport failures local to their client, never treat login rejection as network outage, and bound expired failure records.

- Isolate Proxmox authentication caches by credentials and connection settings, prevent cross-site ticket reuse through custom transports, and keep rejected API tokens from falling back to password login.

- Preserve stored Proxmox API tokens and authentication realms in generic controller discovery, deep sync, and the shared adapter factory.

- Align saved TrueNAS controller checks with onboarding API-key authentication; reuse live adapter connections and close test connections on failure.

- Project stored controller errors and bounded error histories through safe diagnostic categories, without rewriting stored records on reads. Connection tests and site probes no longer expose adapter message/error bodies; new connection-failure records and handler logs use fixed hints or bounded HTTP status codes while preserving tenant/site access checks.

- Roll back failed discovery inventory work before recording errors, recheck and lock current controller/site/organization authority for failure bookkeeping, and use fixed safe diagnostics for new failure records/events. Preserve previously committed work, bound and sanitize rewritten error history, and retain a failed outcome when bookkeeping or event transport is unavailable.

- Make discovery lease acquisition fail closed on unavailable or ambiguous Redis responses; retain an acquisition-specific token and compare-and-delete on cleanup so expired workers cannot release a successor. Preserve global/per-organization keys, contention skips and 900-second leases; do not claim renewal or side-effect fencing.

- Prevent discovery MAC matching and insert-conflict recovery from reassigning another tenant’s devices. Recheck and lock current inventory authority after adapter I/O, reject unsafe site mappings, and report controller refusals/exceptions as aggregate failure. The global MAC constraint and post-commit deep-sync/event limits remain explicit in `docker/DISCOVERY-DEVICE-AUTHORITY`.

- Reserve tenant/site ownership before discovery job publication and authorize status reads against current site authority. Expose only bounded discovery aggregates and fixed failure messages; preserve a reviewable task ID after uncertain broker acknowledgement. Legacy unowned IDs now return 404; see `docker/DISCOVERY-JOB-SCOPE`.

- Keep raw worker exceptions out of tenant-visible task failure, retry and revoked records, including legacy reads. Preserve scoped status and retry counts, avoid rendering exceptions in FreeSDN hooks, and stop unowned Celery-result fallback reads. Internal Celery result/log privacy and successful task payload contracts remain separate; see `docker/TASK-FAILURE-PRIVACY`.

- Bind report-recovery qualification to the exact backend image’s single Alembic head instead of a fixed historical revision. Verify every restored database before its mail probe; preserve the existing synthetic restore, quarantine and replay controls. See `docker/REPORT-RECOVERY-SCHEMA`.

- Persist in-app notifications and pending realtime events in the caller-owned transaction. Recover committed publication through a bounded worker with current-recipient checks, per-row locking and stable event identities; explicitly persist post-commit camera, plugin and scan notifications. Migration020 retains legacy bells and refuses pending queue loss. Redis acceptance is not browser acknowledgment, and crash recovery may duplicate publication. External delivery retries remain separate. See `docker/INAPP-EVENT-OUTBOX`.

- Restrict personal notification events to the addressed user on every event WebSocket, including unrestricted organization users. Reject conflicting recipient envelopes while preserving tenant, subscription and site checks. See `docker/NOTIFICATION-RECIPIENT-ROUTING`; transaction/outbox recovery remains separate.

- Retain a separate acquisition token at every solo-lock release site so an expired run cannot release a newer run in the same process. Migrate discovery, monitoring, reconciliation, gateway sync and event replay; preserve task outcomes when release transport fails. Custom helper callers must pass the returned token; lease expiry is not execution fencing. See `docker/SOLO-LOCK-OWNERSHIP`.

- Reserve tenant-owned task progress before broker publication, preserve it throughout worker startup and lifecycle hooks, and isolate cached progress across Celery requests. Refuse unreserved submissions and report uncertain broker acknowledgements with an inspectable task ID without overwriting worker results; see `docker/TASK-PROGRESS-OWNERSHIP` for crash, expiry and outcome-classification limits.

- Bind delayed agent-offline alerts to the exact committed disconnect transition and current live tenant/site/agent state. Reload current destinations and names, retain explicit organization scope, and mark notified only after actual delivery outcomes and a conditional current-state update. Refuse legacy tasks without a transition epoch and retain documented broker/crash/concurrency limits; see `docker/AGENT-OFFLINE-AUTHORITY`.

- Require explicit source-built FFmpeg security coverage alongside image package scans. Inspect immutable local images without starting them, verify bundled source and runtime hashes, generate native CycloneDX inventories, and fail on missing coverage, stale databases, suppressed findings or a failed vulnerable-version scanner control. Gate backend/go2rtc CI and bind the local Docker audit to Trivy’s image ID; see `docker/NATIVE-MEDIA-SECURITY`.

- Build backend and optional go2rtc media tools from signed, SHA-pinned FFmpeg 9.0.2 source against stable Alpine libraries. Include the source, licenses, recipes and runtime hashes in the images, preserve the supported codec/acceleration configuration, and document removed upstream legacy codec names and hardware/architecture qualification limits in `docker/FFMPEG-UPGRADING`.

- Apply requested HLS low, medium and high quality presets to H.264 inputs instead of silently copying the source; preserve explicit source quality. Document the additional encoding cost and add decoded-media regressions for H.264/HEVC live and recorded output. See `docker/HLS-QUALITY-PRESETS`.

- Release recorded HLS sessions and stop heartbeats after terminal playback failure, abort stalled manifest requests at the startup deadline, and isolate cleanup across playback changes. Permission refusals no longer trigger snapshot fallback; demo and source-refusal behavior is preserved. See `docker/CAMERA-PLAYER-LIFECYCLE`.

- Coordinate HLS sessions across API workers on one Linux host through a private shared media volume and bounded same-UID control socket. Preserve current camera authority checks, serialize session metadata during stop, and drain owned media on shutdown. Owner loss requires playback restart; see `docker/HLS-COORDINATOR` for deployment and failover limits.

- Bound private HLS FFmpeg diagnostics to a 64 KiB prefix while continuing to drain excess output, including after diagnostic write failure. Reap capture tasks on stop, replace dead live/failed recorded producers, and retain reuse of successfully completed recordings with media. See `docker/HLS-STREAM-LIFECYCLE`.

- Scope HLS reuse to exact camera, organization, source and encoding identity. Recorded sessions and bounded probe caching also distinguish full start time and duration, so a failed window cannot poison a different recording request. Cache/session keys avoid raw credentials, and playback URL-build warnings omit native exception text. See `docker/CAMERA-SESSION-IDENTITY`.

- Bind HLS FFmpeg and camera FFprobe children to their Linux worker lifetime, with a parent-race check and refusal of privileged executables. A worker crash terminates its directly owned media children; ordinary cancellation cleanup remains intact. See `docker/CAMERA-CHILD-OWNERSHIP` for scope and remaining multiworker/session limitations.

- Recorded-playback discovery now uses the bounded codec-probe runner and reaps canceled children. Nonzero exits, malformed metadata and oversized output remain inconclusive instead of becoming cached playback verdicts. Definitive no-video/zero-dimension results and existing codec normalization are preserved. See `docker/CAMERA-RECORDED-PROBE`.

- Camera codec probes now discard native stderr, bound metadata output, reap their child on timeout or cancellation, and reject malformed response shapes without copying private diagnostics into application logs. Normal codec/resolution/bitrate results remain available. HLS worker ownership and FFmpeg stream lifecycle remain separate work. See `docker/CAMERA-PROBE-LIFECYCLE`.

- Camera access resolution now excludes soft-deleted groups while retaining direct grants, active-group merging and independent role permissions. Historical memberships and grants can remain stored without continuing to confer group access. This is a current-query revocation check, not concurrent-effect fencing or multiworker streaming coordination. See `docker/CAMERA-GROUP-GRANTS`.

- Every HLS continuation route now validates complete session metadata and current camera/site/live-or-playback authority before touching stream state or returning a file path. Camera lookup distinguishes identity from its site value and refuses missing/deleted targets with 404; existing tenant playlist/segment camera checks are retained. Platform access uses the existing unscoped-superadmin policy, so org-less scoped credentials fail closed. Playlists and segments prohibit storage and shared caching. Multiworker stream ownership and per-viewer leases remain separate lifecycle work. See `docker/CAMERA-CURRENT-ACCESS`.

- Production automation execution now resolves committed rule definitions from the database for each scoped event and manual run, and checks the same definition again immediately before each action after any configured delay. Deleted, changed, disabled or unavailable definitions stop the remaining chain even when ordinary action errors may continue. Tenant activity and manual request scope are checked against current records; rolled-back cache edits cannot authorize actions. Explicit manual execution retains disabled/paused-rule compatibility. Cache-based management views, the race after the final check, durable event delivery and exactly-once external effects remain separate limits. See `docker/AUTOMATION-RUNTIME-AUTHORITY`.

- Automation edits now hydrate a validated replacement from the scoped database row instead of assigning raw action/condition dictionaries to the live engine. Missing records no longer report a successful edit, and failed lookups, invalid shapes or failed flushes leave the previous runtime object untouched. Required patch fields reject explicit null while descriptions and conditions can still be cleared. Cross-worker invalidation and rollback after a successful flush remain separate lifecycle work. See `docker/AUTOMATION-EDIT-INTEGRITY`.

- Notification providers now return fixed error categories and numeric protocol status codes instead of raw transport exceptions, private endpoint addresses or vendor reply bodies. SMTP permanent refusals stop retrying while temporary refusals and HTTP rate limits retain retry eligibility. Delivery errors, verification failures and provider logs follow the same privacy boundary. Existing stored diagnostics are not rewritten. See `docker/NOTIFICATION-PROVIDER-ERRORS`.

- Notification batches now send recipients sequentially while using the caller's database session, preserving each tracking identity and avoiding concurrent flushes. Cancellation stops before later recipients start and publishes no batch retries; ordinary provider refusals remain visible while later recipients can proceed. This keeps transaction ownership unchanged and does not provide a transactional outbox or exactly-once delivery. See `docker/NOTIFICATION-DISPATCH-SESSION`.

- Delivery provider loading now selects the exact organization, with platform scope restricted to platform-owned providers. Reloads discard stale authority before resolving enabled providers and install the replacement map only after a complete successful load. Default selection is deterministic. Administrative provider listing retains its separate all-tenant semantics. The support document now consistently identifies the sole maintainer and makes no unsupported funding or service-level promise.

- The isolated HA proxy check now accepts installed Docker image IDs, resolves tagged inputs to immutable IDs before creating containers, and reports both exact tested images. A missing image ID is refused without attempting a registry pull. This remains a single-host proxy smoke check, not multi-host HA qualification.

- Notification retries now verify the persisted delivery organization, channel, subject, lifecycle and next attempt before sending, and serialize competing retries with a database row lock. Explicit providers must remain enabled and correctly scoped; platform retries cannot use tenant providers. Broker rejection no longer appears as successful scheduling, exhausted retries cannot enqueue an extra attempt, provider exceptions are sanitized, and skipped outcomes remain skipped. This does not provide a durable outbox or exactly-once external delivery.

### Notification outcomes and retry identity

- Preserve failed notification attempts, distinguish policy skips from sends,
  and report partial failure through Fabric without exposing transport details.
- Require explicit in-app recipients to be active, non-deleted users of the
  supplied organization before persistence or event publication.
- Refuse in-app persistence failures instead of publishing phantom creation
  events after a failed flush or commit.
- Keep cancellation visible and bind retries to the exact flushed delivery row
  instead of guessing by subject/channel and risking another recipient's row.
- A flush is not a commit or proof of final delivery. Transactional outbox,
  shared-session concurrency and broker-failure qualification remain separate.
  See `docker/NOTIFICATION-OUTCOMES` for the limits.

### Signed marketplace catalog publication

- Refresh the bundled catalog to the first signed, expiring serial with the
  existing publisher identity and 12 reproducible packages at new versioned URLs.
  The live registry retains the previous 12 archives byte-for-byte.
- Require the publisher reproducibility and freshness checks to pass instead of
  treating the legacy catalog defects as expected failures. Keep the SDK author
  example aligned with the published hello-world manifest.
- Catalog signing/deployment is separate from application/container release
  qualification; expiry and independently retained restore floors still apply.

### Fabric staged-write target lifecycle

- Refuse staging against a deleted controller or a controller under a deleted
  site, including when the caller omits site_id. Preserve tenant and per-user
  site filtering and legitimate multi-site controller mappings.
- This checks target state at lookup; it does not claim to prevent a concurrent
  deletion after lookup or replace the final apply authorization checks.

### Fabric executor and handler exception privacy

- Keep raw database, adapter, artifact and plugin exception details out of
  normalized operation results and executor logs. Preserve fixed error codes,
  the invocation API's failure mapping, staged-write cleanup and cancellation.
- Remove raw exception text from the seven VPN and VoIP Fabric handlers. Retain
  their error codes, successful output, site scope and cancellation behavior.
- Normalize built-in notification and webhook dispatch/transport/URL exceptions
  without copying secrets from exception text into results or notification logs.
- Keep successful outputs and declared handler refusals unchanged. This is a
  bounded exception-handling fix, not a claim that all handler output or all
  historical records have been sanitized.

### Optional image security and development dependency volumes

- Update Prometheus's OpenTelemetry modules to 1.45.0 to address
  CVE-2026-81870. Preserve the verified Prometheus 3.14.0 source and UI locks.
- Use Node 24.21.0 LTS on Alpine 3.24 for the optional development environment.
  The production frontend remains compiled assets served by Caddy.
- Install development dependencies with npm ci and invalidate cached dependency
  volumes when the lockfile, npm configuration, Node ABI, libc or package manager
  changes. Failed installs do not start Vite or retain a successful cache stamp.
- This changes the development container's libc. Existing dependency volumes are
  reinstalled; native addon and architecture support requires explicit testing.

### Fabric Connection persistence outcomes

- Report a failed or uncertain final database commit as a failed Connection run,
  retaining individual step outcomes and warning that external effects may
  already have occurred. Attempt rollback and close the session without exposing
  database exception details or automatically retrying uncertain effects.
- Preserve normal commit behavior, failed-step details and cancellation. This is
  an outcome-reporting correction, not transactional delivery or rollback of
  hardware, notifications, webhooks or separately committed staging records.

### Fabric read scoping and firewall result fidelity

- Always intersect network client pages and statistics with their organization,
  any requested site, and any explicit site-grant set. Supplying a site filter
  must not replace tenant authorization, and an empty explicit grant stays empty.
- Pass invocation site restrictions into Fabric network-client and firewall-alert
  reads; filter storage-health reads before contacting providers and exclude
  controllers attached to deleted sites.
- Unpack the firewall service's actual page/total result and expose the real IDS
  signature_name field. Empty pages now return no alert rows instead of two
  placeholders. Read failures return fixed messages without raw client details.


### Camera snapshot authority through Fabric

- Recheck the stored author's active state, organization, current camera-view
  permission, site access and per-camera live grant before a Fabric snapshot can
  open a device connection. Preserve a caller's narrower invocation site scope.
- Refuse unavailable/deleted/foreign targets and authorization lookup failures
  before capture or artifact storage. Authorized snapshots preserve the JPEG
  artifact flow; adapter errors no longer expose raw device/client details.


### Fabric shared coordination refusals

- Require explicit successful shared event and cooldown claims before unattended
  Connection execution. Missing event identities, client failures, timeouts and
  malformed replies now refuse instead of proceeding or using worker-local state.
- Retry failed client construction on a later event, preserve uncertain claims,
  avoid exposing client exception details, and retain the existing shared key
  namespace. Explicit operator test runs still use their existing permission and
  staging gates without an event claim.
- These expiring claims are not durable delivery or exactly-once effects. Upgrade
  every event worker before relying on outage refusal; old workers remain unsafe.


### Fabric scope lookup refusals

- Stop native automation and Fabric Connection steps before the executor when
  a stored author's site grants cannot be verified. Missing, inactive or deleted
  author rows and database failures must not turn into unrestricted access.
- Reject soft-deleted authors in the permission checker, and keep database
  exception details out of permission/scope refusal messages. Preserve the
  existing behavior for resolved administrators, users with no site grants and
  explicitly permission-free native operations with no actor.

### Native camera automation authorization

- Recheck the stored rule author's active account, organization, current module
  permission and camera/site grants before native camera adapter creation,
  including explicit read-only and unknown site permission ceilings.
- Refuse missing or revoked authority and authorization lookup errors without
  copying database exception details into action history. Action parameters
  cannot override the execution context's author or organization.
- Keep authorized adapter behavior unchanged; this does not establish in-flight
  cancellation, rule-cache synchronization or hardware acceptance.

### Stable JavaScript build tools

- Update release Docker builders and CI to npm 12.1.0, and the Prometheus UI
  builder to pnpm 12.6.0. Keep Node 24.21.0 LTS and the reviewed application
  dependency locks; these tool updates do not authorize dependency major bumps.
- Align frontend/n8n package-manager declarations and describe Caddy accurately
  as the default TLS edge, with NGINX as the optional profile.

### Automation rule subscription replacement

- Replace an existing rule's event subscriptions atomically in the local engine
  instead of appending duplicate entries or retaining its previous pattern.
- Remove all obsolete entries on deletion, clear corrected missing-pattern
  diagnostics and refresh the event index after a successful rule-edit flush.
- This fixes local registration and edit behavior; synchronization of cached
  rule state across workers and database rollback remains a separate concern.

### Automation alert-resolution outcomes

- Record missing, foreign, already-resolved or unavailable alert targets as
  failed actions. Preserve `resolved` output while returning the standard
  `success` result, so stop-on-error chains and execution history stay truthful.
- Use the nullable system actor for automated resolution instead of an invented
  user UUID that violates the alert's foreign key. Human API attribution remains
  unchanged; system events use JSON null rather than the string "None".

### API worker route-cache initialization

- Build static trailing-slash aliases from route metadata instead of compiling
  the entire OpenAPI document on each worker's first request. Keep nested router
  prefixes, schema visibility and dynamic plugin cache invalidation unchanged.
- Add real ASGI regression checks for authorization, request bodies, query
  strings, method refusal and complete application path equivalence. This change
  does not alter worker counts, preload, memory budgets or HLS session ownership.

### Event automation coordination

- Refuse unattended actions when event claims, cooldowns or hourly rate-limit
  checks are unavailable, malformed or uncertain. Do not fall back to local
  counters or erase a claim whose response may have been lost.
- Keep same-timestamp attempts distinct in the atomic rate-limit set. Expose
  organization-scoped refusal diagnostics for the responding worker through the
  automation summary API, without counting refused work as an execution.
- Document missed-event, claim-expiry, restore, manual-trigger and diagnostic
  limits in `docker/AUTOMATION-COORDINATION`; no exactly-once claim is made.

### Authentication recovery fixture validation

- Seed a supported username/password credential in the isolated authentication
  recovery rehearsal. Verify that fresh logins before and after recovery can
  list the restored credential through the real API without exposing secrets,
  in addition to checking unchanged ciphertext and both vault derivations.

### Optional NGINX TLS startup

- Refuse startup when TLS is selected but certificate/key files are missing,
  empty or unreadable. Never silently substitute an HTTP-only configuration.
  Explicit `SSL_MODE=off` remains available for separately secured deployments.
- Document certificate ownership, restricted runtime key copies, renewal and
  nonstandard-port limits in `docker/NGINX-TLS`.

### Marketplace freshness and health dashboard routing

- Persist a signed catalog serial floor, reject expired/replayed/substituted
  snapshots, and bind install/update authorization to the current accepted
  snapshot. Recheck freshness after downloading before loading plugin code.
- Make catalog acceptance atomic. A signed empty snapshot withdraws every offer;
  installed plugins keep running. Offline seeds are browse-only, insert-only,
  and cannot replace accepted catalogs or revive withdrawals.
- Migration 019 leaves legacy catalog rows untrusted until a fresh signed sync.
  The old publisher catalog must be re-signed before rollout. Read
  `docker/MARKETPLACE-FRESHNESS` for independent restore floors, publisher trust
  changes, clock requirements and downgrade refusal.
- Separate edge liveness at `/healthz` from dashboard routes at `/health` and its
  tabs, including nginx profiles and installer probes. Installation acceptance
  now checks dashboard HTML and security headers, not only HTTP 200.
- Show backend marketplace refusal reasons and sync receipts. Constrain health
  cards and issue rows on narrow screens so child content is not clipped.
- Show N/A for an unavailable worst health component. Preserve actual zero and
  100 observations instead of labeling missing components "unknown: 100".


### Health observations and production maintenance packaging

- Preserve measured zero health scores and expose missing scores as unavailable.
  Exclude unknown records from device/site/organization/module/WAN/SLA aggregates,
  weight site averages by measured records, and expose measurement coverage.
- Stop injecting perfect firmware/error scores into scheduled health updates and
  require a collected running configuration before scoring drift. Reachability
  is no longer reported as time-window uptime; absent trend history stays unknown.
- Render N/A and chart gaps for unmeasured values. Existing historical assumptions
  cannot be certified retroactively; read `docker/HEALTH-MEASUREMENTS` for limits.
- Include the legacy VPN profile audit/encryption command in the production image
  and execute its default read-only mode during real installation qualification.

### Preserve independent VPN profiles and encrypt site configuration writes

- Scope controller imports to their exact site, organization, VPN type,
  controller and server identity. Preserve unrelated profiles; refuse ambiguous
  duplicates. Manual OpenVPN imports can select an existing profile explicitly
  in the site dialog and cannot convert another VPN type or controller profile.
- Encrypt OpenVPN content through both site create/update paths. Correct site
  profile response types so real database UUIDs and timestamps serialize normally
  instead of failing after a successful create. Secret content remains write-only.
- Show standardized backend conflict messages and field validation details in
  shared form dialogs instead of hiding them behind a generic HTTP status error.
- Provide a bounded, audit-first legacy plaintext encryption tool with an explicit
  apply flag, per-batch transactions, ciphertext verification and resumable counts.
  Read `docker/VPN-PROFILE-MAINTENANCE`; this does not erase old plaintext-bearing
  backups or rotate affected VPN identities automatically.
- Add an owned 512 MiB PostgreSQL tmpfs pressure/restart qualification, independent
  mount/ownership safety checks and CI evidence capture. It does not fill the host
  disk or establish production application/HA failure recovery or RTO/RPO.

### Preserve SLA observations and incident lifecycle

- SLA evaluations no longer infer site/organization uptime or client satisfaction
  from a composite health score, or count missing/non-finite targets as successes.
  Incomplete observations clear current compliance to unavailable and do not write
  numeric snapshots; measured targets retain breach handling. Site health queries
  independently enforce organization ownership. The UI explains observation
  limits and new site policies no longer include an unsupported uptime target.
  Existing historical reports remain unchanged; see `docker/SLA-MEASUREMENTS`.
- Keep acknowledged incidents in the unresolved lifecycle and dashboard count;
  update them without replacement, close retained duplicates on recovery, and
  prevent acknowledgement from reopening resolved incidents. Serialize overlapping
  policy evaluations with transactional row locks and skip already claimed work.
- Honor per-metric consecutive-violation confirmation using persisted complete
  observations. Missing/partial observations and configuration changes restart
  confirmation; legacy snapshots begin a new sequence. Pending violations affect
  compliance without prematurely creating an incident. No schema migration is needed.

### Distinguish zero SLA measurements from missing data

- Evaluate site/organization health scores of zero instead of dropping them as
  missing. Preserve zero compliance in the summary API.
- Show unmeasured policy compliance as unavailable, without a fabricated 0%
  gauge. Use the same measured-value severity for the summary card and policy
  gauges; a measured 0% is not styled as success.
- Preserve measured zero and unavailable values throughout evaluation and display.
  Measurement-source corrections are described above.

### First-time VPN import persistence

- Fix first-time manual OpenVPN and gateway VPN imports failing after validation
  because they referenced a nonexistent database attribute. New configurations
  now inherit the organization from the already validated site, retaining
  encryption at rest and the existing ownership checks.
- Add first-create and reimport ownership/encryption regressions. This fixes
  configuration persistence; it does not certify tunnel connectivity or
  multi-profile/concurrent import behavior.

### Reporting memory bounds and operational qualification

- Count SLA incident severity/status in PostgreSQL instead of loading every
  matching incident and its JSON/text payload into the API or worker. Preserve
  tenant, site-grant and half-open interval filtering and the report format.
- Extend isolated Lite acceptance with a verified 16 MiB report-volume ENOSPC
  drill and bounded concurrent HTTPS/report/event/queue workload. Retain normal
  rate limits and verify generated archives after recreation and encrypted
  recovery. CI runs a short workload; a longer local run is separate evidence.
- Clarify Linux amd64 support in the release guide; building on ARM64 is not
  qualification. See `docker/CAPACITY-ACCEPTANCE` for workload limits.

### Private installer configuration and Lite recovery acceptance

- Mount the backup client's unused inherited PostgreSQL data directory on tmpfs,
  preventing container recreation from leaking anonymous database volumes while
  keeping the actual backup archive volume persistent.

- Create/update installer environment files with verified mode 0600, preserve
  existing vault/password/auth/mail settings, and refuse symlinks, hard links,
  special files, foreign ownership, concurrent changes and unsupported permission
  semantics. Validate CLI hostname/email/required arguments before building.
- Keep the configured HTTPS public and report origins consistent. Keep report
  mail opt-in separate; do not automatically mint or rotate a recovery epoch.
- Add an isolated real Compose rehearsal for HTTPS cookie/CSRF authentication,
  dashboards, PDF/CSV archives, all five worker queues and encrypted recovery of
  PostgreSQL, TimescaleDB and application files with vault-key preservation and
  separate JWT key rotation. Document limits in `docker/INSTALL-ACCEPTANCE`.
- Replace unsafe blanket rebuild/restart advice with explicit existing-site
  database/queue migration requirements and retained-backup/source fencing.
- Update Caddy's three OTLP trace exporter modules from 1.43.0 to 1.46.0,
  matching the existing OpenTelemetry core generation and addressing the upstream
  endpoint-logging advisory CVE-2026-81870. Node remains on the pinned LTS line.

### Report-mail recovery boundary and input validation

- Require an independently managed `SLA_REPORT_DELIVERY_EPOCH` UUID4 for report
  mail. Migration 018 preserves old notice history without approving it. After an
  offline restore with a fresh epoch, old active notices become unknown for relay
  reconciliation; they are not retried. Old schedules pause pending reapproval,
  and reapproval permits future reports only. See `docker/SLA-REPORT-DELIVERY` for
  source fencing, configuration consistency and rollback restrictions. Restoring
  the old epoch still permits replay; automatic restore detection is not claimed.
- Add an isolated real PostgreSQL dump/restore and verified SMTP TLS rehearsal,
  including a duplicate-delivery negative control, empty/rotated epoch protection,
  retained archives/history, fresh approvals and process/cache restart.
- Reject malformed schedule recipient types as validation errors and disallow a
  trailing newline in recipient addresses.
- Correct public authorship and review statements: one owner/developer maintains
  the project with AI tooling; independent peer review and enterprise support
  coverage are not claimed.

### Authorized SLA report notices and SMTP certificate verification

- Add the Reports tab for PDF/CSV generation and downloads, schedule review,
  delivery status and cancellation of pending notices. Notices link to reports
  behind sign-in and live organization/site authorization; no attachments or
  arbitrary external recipients are supported.
- Commit approved notice records with scheduled reports. Recheck actor/recipient
  authority on every attempt, preserve identity/scope ceilings, bound transient
  retries and keep uncertain SMTP acceptance out of automatic retry. Worker and
  DB-result interruptions remain visible as unknown outcomes.
- Require trusted STARTTLS certificates for SMTP send/verification. Migration 017
  requires SMTP re-verification and leaves every existing schedule opted out of
  mail. Read `docker/SLA-REPORT-DELIVERY` before enabling notices, restoring the
  database or downgrading; terminal delivery history is not automatically pruned.

### Queue backup recovery qualification and analytics scope

- Add an isolated saved-backup rehearsal covering RDB, multipart AOF, wrong-mode
  empty/stale loads, corrupt and incomplete backups, expired results, and real
  Celery consumption of an explicit synthetic-only manifest. Original backups
  remain unchanged and reserved work stays quarantined. Read
  `docker/redis/QUEUE-BACKUP-RECOVERY`; customer source selection, migration and
  hardware replay are not authorized by this fixture.
- Keep an explicitly empty analytics site-grant filter empty. It can no longer
  fall through to an organization-wide query, including with a pinned site.

### Offline legacy queue inventory

- Add a guarded read-only inventory for isolated disposable Redis/Valkey copies.
  Account for DB0/1/2 priority queues, FIFO positions, reserved deliveries,
  binding metadata and results; flag duplicate/conflicting jobs and unknown
  completion rather than automatically replaying work against devices.
- Refuse unsafe source containers, changed datasets, unknown formats and bounded
  scan failures with an incomplete receipt. Preserve private evidence separately
  from the shareable aggregate receipt. Read `docker/redis/QUEUE-INVENTORY`;
  backup loading, authoritative-source selection and HA cutover remain separate,
  unqualified operator procedures.

### Authentication recovery without changing vault keys

- Add optional `JWT_SIGNING_KEY` across API, MFA and rate-limit verification and
  all Compose backend services. Once set, only that key validates JWTs; existing
  installations with an empty value preserve their previous behavior. Keep
  `SECRET_KEY` and `ENCRYPTION_SALT` unchanged to preserve encrypted credentials.
- Document a coordinated offline recovery cutover and add a disposable real
  database restore rehearsal. A restored account token-version plus one is not
  sufficient to reject tokens issued after the backup. Key changes require all
  old processes fenced and all replicas recreated; they are not rolling updates
  or automatic incident recovery, and do not revoke non-JWT credentials.

### Durable security decisions and camera discovery

- Move JWT revocation and single-use refresh/reset/MFA claims from the evictable
  Valkey cache to committed PostgreSQL rows. Refuse authentication/claims when
  the security store is unavailable and do not acknowledge failed logout writes.
- Add migration 016 with an account token-version and device-session cutover,
  plus bounded expiry maintenance. Existing sessions, reset links and pending
  MFA challenges must be renewed. Read `docker/TOKEN-REVOCATION-UPGRADING`:
  stop old application processes, preserve encryption keys, and rehearse recovery.
- Correct UniFi Protect discovery to use the defined RTSP, motion and PTZ
  capabilities instead of nonexistent enum members that broke camera inventory.

### Memory pressure and authenticated appliance connections

- Give Lite its own 96 MiB Valkey data budget inside its 256 MiB container.
  Reduce the shipped Pro/Max default data budget to 256 MiB and disallow extra
  swap for data nodes. The prior Pro budget can OOM during persistence without
  swap. Config mounts fail if missing; `REDIS_CONFIG_PATH` selects an operator
  config without a hidden command-line override. Existing env files and HA
  rewritten configuration require review; drain/reconcile work before reducing
  a live queue's budget.
- Add a blocking disposable memory gate: cache eviction, non-expiring queue
  exhaustion, AOF/RDB with concurrent writes, zero OOM/swap, and recreation with
  queue-content verification. These checks do not establish fleet capacity.
- Default new controller/probe and TrueNAS/hypervisor onboarding verification
  to on. TrueNAS REST always uses HTTPS; a WebSocket certificate rejection
  cannot trigger a REST fallback. UniFi Protect's camera service no longer
  disables verification, and authenticated HTTP redirects are refused.
- Support an additional private appliance CA through a read-only mounted PEM
  and `FREESDN_DEVICE_CA_BUNDLE` for TrueNAS and Protect. Existing explicitly
  insecure controller records are preserved for operator review, with warnings;
  this does not certify every other adapter's transport policy.
- Apply the same certificate policy to TrueNAS file transfers, and refuse
  download URLs selecting another origin or protocol. Read `docker/DEVICE-TLS`
  before upgrading appliances that previously relied on unverified certificates.

### Valkey HA recovery and breaking topology change

- Replace DNS-based Sentinel discovery with reserved numeric addresses on the
  existing Compose network. A stopped Docker service no longer sends Sentinel
  into repeated blocking DNS lookups. Keep the normal quorum and TILT safety.
- Persist Sentinel elections and data-node role configuration in five separate
  named volumes. A promoted node no longer reverts to its bootstrap replica
  role when recreated. Both data nodes use the same authenticated persistence,
  memory policy and command restrictions.
- Bound application discovery/connect attempts and disable automatic replay of
  ambiguous HA commands. Existing sync and async clients are exercised through
  real stop, SIGKILL, rejoin, reverse failover and loss of Sentinel majority.
- Specify the broker/result database on every Celery Sentinel URL. Previously
  only the last URL carried it; endpoint rotation could move workers and
  producers to different databases and strand jobs after failover.
- Bound Celery broker, result and Sentinel socket connections so a stale
  master address cannot stall workers on a kernel TCP timeout during recovery.
- Refuse unmarked existing data, changed node identity and uncoordinated
  credential changes. Read `docker/redis/HA-UPGRADING`: migration from the old
  HA volumes and online credential rotation are not qualified. These changes
  are not safe to apply as an unattended image-only upgrade.
- Add a disposable fault qualification to blocking CI. The old shell failover
  drill now invokes that isolated qualification with explicit image/report
  arguments; it no longer pauses an existing deployment.
- This remains a single-host topology with asynchronous replication. It does
  not provide host-loss protection, partition fencing, zero-RPO or a measured
  production RTO. A passing laboratory drill is not enterprise certification.

### Database runtime: upgrades in place

- Keep PostgreSQL and LogDB on the Debian runtime at PostgreSQL 18.6. Build
  TimescaleDB 2.30.2 from checksum-verified source with its license notices,
  retaining the 2.30.1 versioned library and install SQL for exact logical
  restores. Keep GPG available for encrypted backups and rebuild the gosu helper.
- Adopt an existing cluster in place. The collation, sort order, `postgres` uid
  (999) and data checksums are unchanged from 26.09.0, so there is no logical
  migration, no new volume and no locale change on upgrade. An earlier candidate
  for this release moved the database to Alpine/musl; it was withdrawn, because
  it would have forced every deployment through an offline dump and restore,
  changed the locale provider to builtin C.UTF-8 and moved the `postgres` uid to
  70. Its measured benefit was a lower scanner count, not lower risk: the
  remaining findings on the Debian images have no upstream fix, and the
  published 26.09.0 image carries more of them, 25 of them fixable.
- Record which runtime created a cluster, and decide before startup or any
  ownership change: an unmarked PostgreSQL 18 cluster, which is every cluster an
  earlier release created, is adopted and marked; a cluster marked with a
  different runtime, a different major version, or a second cluster layout in
  the volume is refused with exit 78 and a message naming what was found;
  `FREESDN_REFUSE_UNMARKED=1` turns adoption back into a refusal.
- Keep the offline migration tool for a cluster the guard refuses, with strict
  preflight, original bootstrap-role preservation, serial Timescale restore,
  content/permission verification and index checks. It never switches the
  deployment or removes original volumes. It creates the recovered database with
  the builtin C.UTF-8 provider whatever the source used, so it does change
  sorting semantics and requires an explicit acknowledgement.
- Fix the HA standby named-volume mount for PostgreSQL 18 and remove shell
  interpolation from replication bootstrap. CI exercises in-place adoption and
  its refusals, logical migration, refusal/rollback, physical replication,
  recreation and manual promotion.
- Serialize primary and LogDB startup migrations across API replicas with a
  transaction advisory lock. Include the guard in the production image and
  verify concurrent startup and lock-owner failure against real databases.
- Route the HA public edge through both API replicas and preserve HTTPS
  forwarding across the internal proxy. Verify WebSockets and upstream loss.

### Build and dependency maintenance

- Update the Caddy expression library to CEL 0.30.0 with a source-hash-checked
  compatibility patch. Build-time tests cover hidden JSON fields and Caddy
  matcher behavior; module versions remain recorded in the vendored binary.
- Update NetBird's compiled STUN/DTLS dependencies and remove its legacy
  TURN v3 / DTLS v2 path. Preserve NetBird routing hooks and filtered interface
  discovery. Fix STUN error propagation and cancellation callback shutdown;
  run local UDP/TCP transport tests with Go's race detector during Docker builds.
  TURN stays on 4.1.1 until NetBird's ICE transport migration is qualified.
- Gate private release image publication on source-level reachable-vulnerability
  scans for NetBird, Tailscale and Caddy, including advisories below High severity.
  Run the same blocking scans in public CI and retain failure evidence.
- Move the backend to patched Python 3.14.8 / Alpine 3.24 while preserving
  application UID/GID 1001, writable volume paths and the VPN sidecar contract.
  Rebuild NetBird and Tailscale from checksum-verified source; runtime Python
  plugin installs use pinned uv 0.12.17 instead of shipping pip/ensurepip.
- Optional plugin dependency installation remains disabled by default. When
  explicitly enabled, require a complete exact-version requirements lock with
  SHA-256 wheel hashes. Reject nested files, alternate indexes, direct URLs,
  source builds and inherited installer configuration. Install the validated
  lock snapshot into a pip-free virtual environment.
- Use patched Alpine runtimes for optional NGINX and Valkey. Preserve NGINX
  and Valkey UID/GID 999, and verify Valkey RDB/AOF upgrade compatibility.
  PostgreSQL stays on Debian and adopts an existing cluster in place; see above.
- Rebuild go2rtc, rclone, Prometheus (including its embedded UI), the PostgreSQL
  exporter and database gosu helper with Go 1.27.2 and locked dependencies.
  Patch PgBouncer OS packages while preserving its upstream configuration and
  UID 70. Include compiled dependency license notices in each rebuilt image.
- Overlay a reviewed Prometheus UI dependency lock, audit it during each fresh
  security build and regenerate the embedded assets and JavaScript license list.
  Image-only Go scans cannot inventory these bundled JavaScript dependencies.
- The go2rtc runtime uses Python 3.14.8 and current Alpine media tools; pip is
  removed. Bake dependencies for custom Python exec sources into a derived image.
- Source-built services are selected by GO2RTC_IMAGE, RCLONE_IMAGE,
  PROMETHEUS_IMAGE, POSTGRES_EXPORTER_IMAGE and TAILSCALE_IMAGE. Their former
  *_VERSION variables no longer select arbitrary upstream binaries; version
  changes must update and qualify the corresponding committed module locks.
  Explicit third-party image overrides require their own security qualification.
- Keep gRPC on the fixed 1.83.2 release where 1.84 is still advisory-affected;
  latest version numbers do not override security or compatibility checks.

- Use Node 24.21.0 LTS and npm 12.0.2 for JavaScript builds, and Poetry 2.5.1 for
  backend dependency installation. CI uses the same PostgreSQL 18.6 and
  Valkey 9.1.2 service versions as the qualified application stack.
- Keep release Docker builders, development images and CI on the qualified
  Node 24 LTS line, with matching Node 24 type definitions. Node and type-definition
  major updates require explicit LTS migration review.
- Make the local frontend CI gate build the correct Docker stage and fail
  immediately on build failure, without reusing a stale image.
- Refresh compatible frontend, website, documentation and n8n dependencies.
  Keep TypeScript 6.0.3 in the frontend until its lint parser supports 7.x;
  pin the n8n workflow development dependency to the upstream stable channel.
- Update the optional HA NGINX image to 1.31.6 on its existing mainline branch,
  and rebuild Tailscale v1.102.4 with a checksum-locked security dependency graph.
  Rebuild images and qualify upgrades before deploying; current versions alone
  do not establish that an image is free of vulnerabilities.

### Backup observability and verified off-site completion

- Wire a restricted backup-status exporter into the optional Prometheus profile; alert on missing/invalid status, failed or disabled backups, missing pairs, and configurable freshness limits.
- Copy only complete database pairs off-site; verify downloaded contents and a remote completion marker before persisting success. Preserve failed attempts and report retention errors separately.
- Keep source backup age separate from copy time, protect the latest acknowledged pair during retention, and document the combined local/off-site scheduling delay and notification setup requirement.


### Upgrade notice

- Refresh 25 compatible backend lockfile packages, including SQLAlchemy 2.0.54,
  Psycopg 3.3.6, Boto3/Botocore 1.43.99 and the Celery process dependencies.
  Redis 6.4.0, Testcontainers 4.13.3, Pydantic Core 2.46.5 and Filelock 3.x
  retain their upstream compatibility constraints. The backend license inventory
  now matches the refreshed lock.

- SLA report timing now uses weekday/month-day, IANA timezone and local clock
  settings instead of rolling 7/30/90-day intervals. The calendar migration pauses
  enabled schedules for timing review, preserving approvals and timestamps.
  Review `timezone`, `time_of_day` and the completed reporting period before
  explicitly re-enabling. At that checkpoint automatic email delivery remained unimplemented; the later
  opt-in notice implementation is documented above.

- The default cache/broker moves from Valkey 8.1.9 to 9.1.2. Back up the
  persistence volume before upgrading. The tested upgrade preserves AOF/RDB
  data; rolling the same volume back to an older server is not validated.
- Runtime and build dependencies are refreshed, including React 19.3,
  TanStack Table 9.2, Vite 8.3, Vitest 5, Node 24 LTS and npm 12.0.2.
  TypeScript 6 and redis-py 6 remain compatibility holds; do not force their
  newest majors past the parser/Celery constraints.

- Existing SLA report schedules without recorded approval are paused during the
  authorization migration. An authorized operator must review the effective
  policies and re-enable each schedule through the schedule API. Names,
  recipients and audit history are preserved. See
  [SLA schedule upgrade behavior](https://docs.freesdn.org/enterprise/sla-management/#approval-execution-and-upgrade-behavior).

### Security

- Require urllib3 2.8.0, including upstream fixes for HTTPS-proxy TLS settings,
  unbounded chunk-size lines and a Deflate streaming loop. Operators using
  HTTPS proxies should use the documented proxy-specific TLS options; do not
  rely on destination TLS settings applying to the proxy.

- Device and identity XML parsing rejects DTDs/entities and oversized UTF-8
  payloads and cannot fall back to an unsafe parser when defusedxml is missing.
  Grandstream provisioning formats its existing XML tree without reparsing it,
  rejects raw overrides that inject element names, and rejects invalid XML 1.0
  characters. The existing SAML login refusal remains in place.

- Scheduled report execution rechecks the approving account, required permission,
  current site grants and approved policy scope. Revoked or changed authority
  pauses a schedule with an explicit reason; promotion does not widen its saved
  site scope. Inaccessible policy references are rejected at approval time.
- Private and public CI now gate complete backend and default frontend images,
  including their OS and embedded binary dependencies. Scan output is preserved
  on failure. Release publishing scans locally built artifacts and pushes those
  same artifacts only after the checks pass.
- The Caddy 2.11.4 edge is rebuilt with Go 1.27.2 and checksum-locked
  patched modules. Its native HTTP, verified HTTPS, WebSocket and streaming
  paths are checked in `scripts/check_edge_runtime.py`. Bundled module license
  notices ship with the image.
- Image security is **not cleared**. The 2026-09-22 candidate removes the
  backend's prior 228 HIGH / one CRITICAL findings and expands blocking CI
  to every distinct production image, including optional profiles. PostgreSQL
  and TimescaleDB still carry unfixed Debian findings; NetBird and Caddy have
  disclosed dependency compatibility holds. Findings are not suppressed, and
  a clean package audit or High/Critical scan alone is not release approval.
- The local Docker audit fails on HIGH findings, missing images/tools, scanner
  errors and malformed output; an incomplete scan can no longer report success.

### Fixed

- SLA schedules honor local calendar boundaries, month-end clamping and DST
  changes. Missed runs coalesce into one latest due report; explicit first-run
  overrides survive re-enabling. A real two-connection PostgreSQL regression
  covers row locking and restart behavior.

- Shared tables retain sorting, filtering, pagination and row selection after
  migration to TanStack Table 9. Real-browser checks cover the new runtime.
- Backend request tests isolate commits inside savepoints. Setup security tests
  no longer rely on rows leaked from another test, and the finalized-setup
  rejection is an active passing regression test instead of an expected failure.

- A failed report schedule uses a database savepoint so the next schedule can
  still be attempted. Concurrent workers skip schedules already locked by a
  worker; report rows and their next-run times commit together.
- Backup health requires an enabled, nonfailed, recent successful run and its
  specific nonempty application/LogDB file pair. Old archives cannot keep a
  failed or disabled backup green. Status files are atomically replaced and
  retain the last successful completion time after a failed attempt.
- Schedule updates reject null required fields and invalid weekday/month-day
  values instead of letting those values reach the database.

### Remaining limits

- Historical limitation: recipients were metadata only. The opt-in SMTP notice
  implementation above now supersedes this limitation within its stated scope.
  Calendar fields and timezones are not yet honored by the 7/30/90-day cadence.
- Local backup health does not verify off-site completion or restore usability.
  The shipped Prometheus configuration still needs a textfile collector/scrape
  path before backup textfile alert rules can fire.

## [26.09.0] - 2026-08-30 - Guards for the things that were failing quietly

A verification release. Most of its weight is new tests, and that is the point:
the recurring failure mode in this project is not a broken feature but a check
that never ran. 273 files changed.

Reconstructed in October 2026 from the published tag's contents; this release
was tagged without a written changelog section at the time.

### Added

- **A route-shadowing guard.** A literal path registered after a same-shape
  `/{param}` route on the same router is unreachable, and the parameterised
  handler answers instead with a 404 byte-identical to a genuinely unknown id.
  `GET /api/v1/modules/events` had been in that state through three separate
  rounds of org-scoping hardening. The check runs against the assembled app, so
  it also covers shadowing introduced by router include order.
- **A migration-chain-matches-models guard**, a recorded schema baseline and a
  legacy-upgrade behaviour suite, so an upgrade path can be exercised against a
  known starting schema rather than only a fresh `create_all`.
- **A write-path mount guard**, so a container missing a writable directory
  fails at test time rather than at an operator's first write.
- **Fabric actor site-grant, collector agent-report, module event-handler
  wiring and plugin registry freshness coverage.**

### Changed

- Discovery scan storage reworked; the agent endpoints extended.
- Backup service changes ahead of the vault work.

### Fixed

- The version shown in Settings came from a hardcoded fallback rather than the
  running release, so any deployment whose infrastructure health call failed
  displayed a months-old version with full confidence.
- Executable bits were not propagated to everything a roll-forward release
  inherits, so shipped shell scripts could arrive non-executable.

## [26.08.4] - 2026-08-24 - Storage you can write to, and observability that acts

Storage was a very good pair of eyes with almost no hands, and the collector was
a dead end. This release makes both do something. The whole storage write path
was validated live, end to end, against a real TrueNAS 26.0 appliance -- not
just mock-tested.

### Added

- **Back up to the TrueNAS you already monitor.** A new backup destination that
  names a managed controller instead of asking you to retype its address and API
  key. Each backup is stored as its own child dataset, so retention prunes it by
  destroying that dataset -- clean, with per-backup ZFS visibility. Save,
  restore and prune were all proven against the real appliance.
- **Storage writes from the Storage page.** Take a snapshot, create a dataset,
  start a scrub, delete a snapshot -- each staged through the same dual-gate
  review-and-apply flow every other managed write uses, and disabled with a
  clear reason on a legacy REST appliance that cannot do them. A Snapshots
  section lists what is there.
- **Observability can trigger automation.** The collector now publishes
  `collector.syslog.received` / `collector.trap.received` onto the event bus
  (severity-floored and rate-capped per source), so an automation rule can act
  on a device's own logs -- the missing first link between "something happened
  on the network" and "do something about it".
- **Storage is a module, not the TrueNAS module.** Health rollups now span every
  storage vendor through a provider registry; Proxmox node storage is the second
  provider, read-only.
- A capability-maturity record for storage, which had none -- rated honestly for
  what is proven live versus staged-but-unfired.

### Fixed

- **An automation rule created in the UI fired on every event in the
  organisation.** The rule form had no field for the trigger event, so it posted
  an empty trigger and the engine matched everything -- amplified by the new
  collector events. Event rules now require a named pattern (a picker in the
  form), refused at both create and update; a rule that names none is reported
  as not-firing rather than silently matching all.
- **Applying a storage change asked for `network:write`.** Every `storage.*`
  feature fell through to the network tier, so a network operator could apply a
  snapshot delete while the operator holding `storage.write` could not apply
  what they had staged. Now correctly storage-tiered.
- The observability rate cap was per-worker (so the real cap was
  worker-count x limit, and defeated at exactly that), and a UDP burst spawned an
  unbounded task per packet with the allowlist checked only after the task was
  created. The cap is now cluster-wide, and unauthorised floods are refused
  before any work is scheduled.
- `POST /agents/{id}/tasks` created a task and never delivered it.

### Security

- Every recursive dataset delete is rebuilt from a validated base plus one
  sanitised id token, so it can only ever target a direct child of the
  operator-nominated dataset -- never a pool root. Verified against every escape
  attempt.
- The staging path-traversal guard no longer false-rejects a ZFS snapshot id
  (`dataset/path@name`), while still refusing genuine traversal.

## [26.08.3] - 2026-08-23 - The plugin system, and a registry to install from

The typed plugin SDK, a scheduler for plugin-owned periodic work, the install
and review endpoints, and the Plugins page in Settings. It shipped alongside the
signed plugin registry going live, which is what gave the install path somewhere
to install from. 95 files changed, +15,621/-407.

Reconstructed in October 2026 from the published tag's contents; this release
was published with no release notes at all.

### Added

- **The typed plugin SDK** grew to cover the capability surface plugins actually
  need rather than the subset that happened to exist.
- **A plugin scheduler**, so a plugin can own periodic work without a core task
  being added on its behalf.
- **Plugin install and review endpoints, and the Plugins settings page**, so
  installing and inspecting a plugin is a supported operation rather than a
  manual file drop.

## [26.08.2] - 2026-08-21 - Writes that said they worked, and did not

A large patch release: 55 fixes and no schema changes. The theme is device
writes that reported success without the device agreeing, which is the failure
mode this project exists to avoid.

Reconstructed in October 2026; the published release notes are the source.

### Fixed

- **Sessions no longer end after one hour.** The refresh endpoint required the
  token in the request body while documenting itself as accepting the httpOnly
  cookie, so the browser sent an empty object and received a validation error.
  The frontend treats a failed refresh as a dead session, so every user was
  returned to the login screen at token expiry.
- **A device write that a Grandstream phone refused reported success.** Seven
  call sites discarded the result, and the reboot path could not report a
  refusal at all, because every failure branch returned success including
  authentication failure.
- **The edge Content-Security-Policy no longer permits arbitrary WebSocket
  hosts.** The hardening had been applied to API responses and not to the page
  that scripts actually run on.
- A factory reset could be confirmed with the string `"false"`.

## [26.08.1] - 2026-08-15 - Security and correctness

A patch release. No new features, no schema changes, no migration required.
Every change is a security fix, a correctness fix, or a documentation correction.

### Security

- Cleared every open dependency advisory across the project (28 high, 20
  moderate at the start of the sweep; 0 remaining). Backend `cryptography`
  49.0.0 to 50.0.0 (PKCS#7 Bleichenbacher oracle) and `aiohttp` 3.14.1 to
  3.14.3 (out-of-bounds read in the C HTTP parser); frontend `nanoid`,
  `js-yaml`, `postcss`, `brace-expansion` and `react-router`; agent `pyasn1`
  0.6.3 to 0.6.4 (three BER/DER decoder denial-of-service advisories),
  `pysnmp` 7.1.28 and `setuptools` 84.0.0.
- Base images updated: PostgreSQL 18.6, Node 26.7.0, nginx 1.31.3.
- Removed five expired CVE suppressions that had outlived the upstream block
  they were waiting on, so the dependency gate is no longer blind to future
  advisories carrying those identifiers.

### Fixed

- **Webhook retries were never delivered.** Failed deliveries were queued to a
  Celery queue that no worker declared or consumed, so they sat in `RETRYING`
  forever and never reached the dead-letter table. No error surfaced anywhere.
- **Single sign-on could not be started from the login screen.** OIDC, SAML and
  LDAP providers could be configured and the callback route worked, but the
  login page offered password authentication only, so a configured provider was
  unreachable.
- **An access-control relock task was never registered with any worker**, so a
  door unlock window could elapse without the database row being restored.
- **`freesdn-agent register` failed against any current controller**, ending in
  a traceback. This is the first command an operator runs.
- The agent's self-updater could overwrite the Python interpreter of a source
  install; it now refuses to run unless it is a frozen build.
- Documentation search on docs.freesdn.org returned an empty dialog and has been
  restored.

### Changed

- Documentation now states the shipped write-safety default correctly. The
  Compose stack runs read-write (`ADAPTER_READ_ONLY=false`) so FreeSDN manages
  your gear out of the box; set `ADAPTER_READ_ONLY=true` for a monitor-only
  deployment. Staged changes still require an explicit apply, and destructive
  operations still require a separate per-action confirmation. Roughly thirty
  pages previously described the opposite default.
- `SECURITY.md` corrected: release downloads are checksummed, not signed (the
  in-app agent update feed is genuinely ECDSA-P256 signed); tokens are HS256;
  rate limiting is 600 requests/minute, Valkey-backed.
- Install documentation corrected: container images are not published to a
  public registry yet, so `docker compose pull` will not work for the FreeSDN
  services; build from source with `./install.sh`. The agent ships a `.deb` and
  standalone binaries, with no MSI or `.pkg` installer.
- Added `AUTHORS`, naming PyPV (Python Platform Ventures) as sole author.

### Removed

- 1,322 lines of backend framework that nothing imported.

## [26.06.1] - 2026-06-01 - First public release

The first public, source-available release. This entry is the baseline;
subsequent releases will document changes relative to it.

### What's in this release

- **Multi-tenant infrastructure controller** - a single pane over network,
  cameras, VoIP, firewall, access control, backup, observability, compute,
  and AI, organized as discoverable modules.
- **Vendor adapters** across tiers - Omada, OPNsense, MikroTik, Proxmox, and
  Hikvision (Production); FreePBX, Grandstream, UniFi, and pfSense (Beta);
  OpenWrt, TrueNAS, generic ONVIF (Preview).
  See the [adapter overview](https://docs.freesdn.org/adapters/overview/)
  for the current support matrix.
- **Staged-write safety** - every device write rides a stage → review → apply
  pipeline behind a dual gate (`ADAPTER_READ_ONLY` + explicit force), with
  audit and rollback.
- **Security model** - app-layer tenant isolation, role/permission RBAC,
  encrypted credential storage, and an SSRF-guarded outbound HTTP path.
  Documented at [docs.freesdn.org/security](https://docs.freesdn.org/security/model/).
- **Deployment tiers** - `lite` (homelab), `pro` (SMB), and `max` (enterprise,
  with an optional HA overlay), all driven by a single `install.sh`. See the
  [deployment tiers guide](https://docs.freesdn.org/deploy/deployment-tiers/).
- **Plugin SDK + Fabric** - extend the platform with your own MIT-licensed
  plugins (no fork required) and wire apps together through the Fabric
  operation catalog.

### Licensing

- Core is licensed **AGPL-3.0-only**. The companion agent and SDK are MIT.

> Honest scope: FreeSDN has been exercised primarily in homelab and small
> lab environments. Treat it as Early Access, validate it against your own
> setup, and report what you find.

### Plugin schedule coordination safety

- Pause scheduled plugin methods when a shared claim or operator settings cannot
  be confirmed. Remove the per-worker fallback that could duplicate execution
  during a Redis outage; an unreadable settings row no longer re-enables a
  default-on schedule.
- Surface worker-local refusals separately from executed run counters and mark
  the scheduler subsystem degraded. Retry Redis client construction on later
  ticks without replaying missed slots. See `docker/PLUGIN-SCHEDULE-COORDINATION`
  for the remaining Redis state-loss, restore and external-idempotency limits.

### Camera HLS idle cleanup

- Reap sessions after activity stops even when a disconnected browser leaves a
  positive viewer count. Heartbeat, playlist and segment activity still keep a
  session alive; explicit final-viewer stop and the hard age limit are preserved.
- Document the remaining process-local HLS ownership boundary. This cleanup fix
  does not qualify cross-worker playback or eliminate recycle-related delays.

### Optional NGINX stable channel

- Align the optional frontend and HA proxy defaults with NGINX stable 1.30.5,
  replacing mainline 1.31.6. Both branches contain the latest upstream security
  fixes; this change makes the release channel follow the stable-channel policy.
  Continue applying available Alpine security updates in the image builds.
