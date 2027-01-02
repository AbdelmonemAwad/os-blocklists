<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-blocklists-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-blocklists-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-blocklists-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-blocklists-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-blocklists-light.svg" alt="os-blocklists - Address, country and JA4 block lists, in one page. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

<p align="center">⚠️ <a href="https://npuforge.org/before-you-install/"><b>Before you install</b></a>: no warranty &middot; official source and licence</p>

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-blocklists/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-blocklists?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-blocklists/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-blocklists/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17967"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17967/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
  <br>
  <a href="#what-is-tested"><img alt="lists in qemu: CINS 15,000 · DROP 1,758 · Feodo 1" src="https://img.shields.io/badge/lists%20in%20qemu-CINS%2015%2C000%20%C2%B7%20DROP%201%2C758%20%C2%B7%20Feodo%201-brightgreen.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="open connections: 3 of 3 cut" src="https://img.shields.io/badge/open%20connections-3%20of%203%20cut-brightgreen.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="JA4: cut 2 s after the handshake" src="https://img.shields.io/badge/JA4-cut%202%20s%20after%20the%20handshake-brightgreen.svg?style=flat-square"></a>
</p>

# Block Lists for OPNsense

Block lists in one place: addresses, DNS names, UT1's web categories - for every client, and since 2026-11-19 by user, for the users User Identity (os-useridentity) names - countries and JA4 fingerprints of TLS clients, gathered into one page - and on a Sophos XGS a cut connection dropped on the coprocessor at once where os-xgs-npu's "Cut in hardware" is on and outbound is blocked too, and else taken out of it with its state (the coprocessor holds no address list of its own to block by - os-xgs-npu's hardware-drop research, issue 519).

> **1.0.10, the latest release (2027-01-01):** what the lists hold and what the cuts did is said in the page's
> language. **1.0.9 (2026-12-31):** the exceptions and the addresses never blocked can be typed in.
> **1.0.8 (2026-12-28):** Apply says what pf did not take, web categories the self-check held off come back
> as they are chosen, and an install is laid down whole or not at all.
>
> **1.0.6 (2026-12-20) and 1.0.7 (2026-12-26):** a self-check at boot, after every update of OPNsense or
> of the plugin, and every hour while a part is off, which switches off only the part whose assumption
> about OPNsense broke - the block rules, the IPS drops or the web categories (see
> [Self-check](#self-check)); a rules hook that fails no longer stops the
> whole filter reload.
>
> **1.0.5 (2026-11-30):** web policies by user and group, for the users User Identity (os-useridentity)
> names. **1.0.4 (2026-11-20):** UT1's web categories through Unbound's own blocklist, a Lookup tab,
> and the source of what the Intrusion Detection drops in IPS mode blocked and cut for a while.
> **1.0.3 (2026-11-18):** a device reaching a command-and-control list blocked and logged by its own
> address, cuts dropped in hardware where os-xgs-npu is installed, lists fetched every two hours within
> each publisher's pace, and ThreatFox with an abuse.ch Auth-Key. **1.0.2 (2026-11-07):** an update
> installed only as signed with the project's release key. Each release's notes say what was tried
> before it; the runs are under [What is tested](#what-is-tested).
>
> **1.0.1 (2026-10-30):** a list chosen again cuts what it names, only its own aliases taken for its
> own, a JA4 watch over the whole minute, and a removal that leaves nothing running. Tested in part
> before the release, in qemu on OPNsense 26.7.7 from the branch that became it; what ran and what did
> not is under [What is tested](#what-is-tested).
>
> **1.0.0, the first release (2026-10-25).** Installed and its page opened on an XGS 3300 (OPNsense
> 26.7.7) before the release; since, on 2026-10-29 in qemu, three lists were applied through it, open
> connections cut, and a TLS connection cut by its JA4 fingerprint (see [What is tested](#what-is-tested)).
> Updated from XGS: Updates when os-xgs-npu is installed, or by its own self-update - see
> [Updates](#updates).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#beside-os-xgs-npu">Beside os-xgs-npu</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

<p>
<a href="https://npuforge.org/docs/manual/block-lists/"><picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-blocklists-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-blocklists-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-blocklists-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-blocklists-narrow-light.svg">
  <img src="https://npuforge.org/readme/tour/os-blocklists-light.svg" alt="XGS: Block Lists in OPNsense on an XGS 3300, one tab after the other, and under each page what was measured: 16,767 addresses of three lists in pf’s tables; three open connections to one that a list gained were cut; 1.9 ms for the answer 0.0.0.0 to a blocked name: no longer than for a name that is not blocked; 95,180 names of one category in force four seconds after it was chosen on the XGS 3300; 6.0 s from the start of a user’s blocked connection to its last byte: dropped in hardware first; 2 s after its handshake a connection with a listed fingerprint was cut; its request was never answered; 2 to 3 s after the Intrusion Detection dropped its packet, the sender was blocked both ways; 1 look finds every list that holds a name or an address, and says in which tab it is; 818 bytes of memory for each name that is blocked by DNS, measured with 241,045 of them." width="100%">
</picture></a>
</p>

**Its page** on the second XGS 3300 with the lab's own traffic, one tab after the other, and under each what was
measured. What each part of it does, step by step: [the user guide](https://npuforge.org/docs/manual/block-lists/).

## What it does

**Firewall: Block Lists** (XGS: Block Lists when os-xgs-npu is installed), one page:

- **address lists** - chosen from a short catalogue of public feeds (`feeds.json`), each answered
  `200` and read as addresses on 2026-10-22: Spamhaus DROP (IPv4 and IPv6), abuse.ch Feodo Tracker,
  Emerging Threats compromised hosts, CINS Army, blocklist.de. Each becomes a URL Table alias of its
  own, `blocklists_<id>`, with counters on, fetched by OPNsense again every two hours by default
  (below). And since 2026-11-17 ThreatFox's command-and-control addresses, which the plugin fetches
  itself with an abuse.ch Auth-Key of the owner's (**ThreatFox**, below);
- **how often the lists are fetched** - "Fetch the lists": every 2 hours (the default), 6, 12 or 24,
  and for each list no more often than the floor kept for it in `feeds.json` (`min_hours`):
  Spamhaus DROP and DROPv6 once a day (Spamhaus's DROP FAQ); Feodo Tracker every 15 minutes at the
  most, a floor of this plugin's own (abuse.ch generates it every 5 and recommends fetching it at
  least every 15: no limit of its own); blocklist.de every 30 minutes at the most (it is generated
  that often); Emerging Threats and CINS Army, which publish no rule, once a day. So with the default, Feodo Tracker and
  blocklist.de are fetched every two hours and the others once a day. The longer of the two is written into the alias's `updatefreq`, in
  days with a fraction as OPNsense 26.7 takes it (0.083333 for two hours; OPNsense's alias updater
  checks every minute and takes anything under a second for never, which nothing here comes near).
  A list is fetched at once, whatever its floor, when its alias is made again: the list chosen
  again, or the plugin or the alias switched off and on. Until 2026-11-16 every list was fetched
  once a day; an alias made before takes the new frequency at the plugin's next Apply, which writes
  it into every alias it owns, and at every install or update of the plugin - by a package, XGS:
  Updates, the self-update or `install/install.sh` by hand: both installers run
  `fetch-frequency.php`, which sets the `updatefreq` of each alias of the plugin's own lists that is
  switched on and a URL table, where it is not what the settings say, and changes nothing else - no
  alias added, removed, switched on or off, nothing else of one rewritten; the countries' alias, one
  switched off and the owner's own are left as they are. config.xml is saved only when one changed,
  and what it did is in the system log (`blocklists`) and the installer's output (until 2026-11-17 a
  package ran the whole Apply instead, its output thrown away, and an update from XGS: Updates ran
  nothing). ThreatFox's list is no URL table, and none of this is its: it keeps abuse.ch's pace (next);
- **ThreatFox, with an abuse.ch Auth-Key** (since 2026-11-17) - "ThreatFox: command-and-control
  addresses" in Address lists: the command-and-control servers of malware that abuse.ch's ThreatFox
  holds, those of the last six months (it expires older ones), as addresses. Since 2025-06-30 abuse.ch
  serves ThreatFox's exports only with an Auth-Key of the user's own, from a free account at
  auth.abuse.ch (in its profile, under Optional); it goes in the setting **abuse.ch Auth-Key**.
  Without a key the list is not made - Apply says so - and nothing is fetched; Feodo Tracker is as it
  was. No URL table can fetch it (the key in the address, a zipped CSV, `ip:port` entries), so the
  plugin's `threatfox.py` does, into an external alias, `blocklists_threatfox` (OPNsense's "External
  (advanced)": OPNsense declares its table and leaves its addresses to the script, which puts the
  list into it with `pfctl -T replace -f -`, the list on stdin, whenever the table does not hold it -
  after a reboot too, without a fetch). It is marked `"c2"`, so it has the "from inside" rule below
  and os-netreport's alert as Feodo Tracker has.
  - *What is taken*: of an export, the indicators of type `ip:port` with the threat `botnet_cc` only,
    as addresses, IPv4 and IPv6, each once. A line that is not one is dropped, and so is an address
    no server on the internet has - private, shared (100.64/10), loopback, link-local, multicast,
    reserved, unspecified, IPv4-mapped, unique local - which blocked both ways could cut the firewall
    off its own networks. The confidence ThreatFox gives an indicator is not looked at.
  - *What is sent to abuse.ch*: the key, in the address of each download -
    `https://threatfox-api.abuse.ch/v2/files/exports/<key>/full.csv.zip` and `.../recent.csv`, as
    abuse.ch's export page asks - over HTTPS with the server's certificate checked, and a User-Agent
    of `os-blocklists`; abuse.ch sees the request come from the firewall's public address, as any
    server does. Nothing else: no address of its networks, no log, no count, no setting.
  - *Where the key is*: in config.xml - and so in its backups and in System: Configuration: History,
    as the other secrets OPNsense keeps are - and nowhere else: not on the page, whose field says only
    "saved" or "not set" (the settings' answer has it empty: OPNsense's write-only field), not in the
    system log, the script's answer or its files, not on a command line or in a configd parameter. A
    text that would carry it, an error naming the address, has it taken out first. An empty field
    keeps the key; **Remove the key**, beside it, takes it out of config.xml, and Apply then removes
    the list.
  - *Its pace, and why*: abuse.ch's Terms of Use give no number - export volumes as reasonably
    expected for non-commercial or non-profit purposes, and no high-volume automatic harvesting - but
    its API changelog of 2026-11-12 does for each export whose name holds "full": up to four times its
    size per account and UTC day, partial and cancelled downloads counted, then 429 until 00:00 UTC;
    and it asks for each full export once a day and the matching recent export for the updates in
    between. So the whole export, `full.csv.zip`, is fetched once a day - 24 hours after the last one
    fetched, and no more than twice begun in a UTC day, a download that broke off included: half of
    abuse.ch's cap, which is the account's, shared by every firewall and tool that uses it. The recent
    additions, `recent.csv`, are fetched as often as "Fetch the lists" says - every two hours by
    default - and never more often than once an hour (`min_hours` in `feeds.json`); the whole export
    takes the place of the recent additions fetched before it. A fetch that failed waits as long
    before its next try; one answered 429 waits for the time abuse.ch gives (`Retry-After`; 00:00 UTC
    without one); after a refused key (401, 403) nothing is sent for a day, or until the next Apply,
    which tries again at once, for a key just replaced. When an export was asked for is written down
    before the request goes, so one the firewall was restarted in, or whose list found no room on the
    disk, counts too; where that cannot be written, nothing is sent. A cron entry runs the script every five
    minutes, and it fetches only what is due; the page's Apply runs it too, in the background.
  - *On a failure* - a download that fails or breaks off, an answer that is not an export, a whole
    export with no command-and-control address in it - the last good list is kept, in pf and in
    `/var/db/os-blocklists/threatfox`. The Lists tab's "ThreatFox:" line says what the list holds and
    from when, and what failed last.
  - *Commercial use*: abuse.ch's Terms of Use say that companies and others with commercial needs
    may need a paid subscription for ThreatFox; that is between the owner of the key and abuse.ch.
- **countries** - one GeoIP alias, `blocklists_countries` (it needs a GeoIP source in Firewall:
  Aliases);
- **the block rules** - registered by the plugin at every filter reload (`plugins.inc.d/blocklists.inc`,
  as os-crowdsec does): inbound from a listed address, and by default outbound to one, on every
  interface, before the interface rules. They are never added to the owner's own rules, so turning
  the plugin off or removing it leaves nothing there. An Apply whose filter reload did not load the
  rules says so in red, with why: configd's answer, or that pf refused the rules and goes on with those
  before; so does one whose list pf did not take into its table, in the words of OPNsense's alias
  updater - a table with no room for it, for one (Firewall: Settings: Advanced, "Firewall Maximum Table
  Entries");
- **a device reaching a command-and-control list, logged by its own address** - a list marked
  `"c2": true` in `feeds.json` (Feodo Tracker and ThreatFox) gets one more rule while outbound is blocked
  (Both ways): `block in log quick` from any to `<blocklists_<id>>`, on the inside interfaces -
  those with an address of their own (a static IPv4 address, or IPv6 static, tracked or by identity
  association) that no gateway names (none in System: Gateways, switched off or not, IPv4 or IPv6,
  and none chosen in the interface's own gateway rules), that take no address from outside (DHCP,
  PPPoE, PPTP, L2TP, PPP, DHCPv6, SLAAC, 6rd, 6to4, PPPoEv6, lease or not) and are not virtual (the
  loopback, a VPN or interface group; one left out is under [Not yet, and why](#not-yet-and-why)) -
  described `Block Lists: blocklists_<id> from inside`, logged whatever "Log blocked packets" says,
  and before the list's other rules (all are priority 1, and OPNsense 26.7 writes one priority's
  rules in the order they were registered). It is never on a WAN, so nothing that comes in from the
  internet is blocked or logged by it. On an inside interface it comes before every other rule, the
  anti-lockout rule too (priority 5: the GUI, and SSH where it is on, passed to the firewall from the
  LAN): should the firewall's own public address be on the list - an address that served a command
  server once and was handed on - a device inside that reaches that address, the GUI opened by the
  firewall's public name or a port forward through NAT reflection, is blocked and logged as from
  inside as well; the GUI is still reached by the firewall's inside address. pf has no one rule for
  "to the list but not to this firewall", so that case is left as it is. Why the rule: the outbound
  rule matches where a packet leaves the firewall, after outbound NAT, so behind NAT its log line
  names the firewall's WAN address, never the device (seen on an XGS 3300, 2026-11-16); this one
  matches where the packet comes in from the LAN, before NAT, and its line carries the device's own
  address - os-netreport's command-and-control alert reads it by that description. It writes one
  line to the filter log for every packet it blocks, about 220 bytes (270 for TCP), and keeps no
  state, so an infected device that retries all day grows the log
  by that much each try: at one try a second about 23 MB a day, kept 31 days by OPNsense's default;
- **open connections cut** - a block rule stops new connections only; with "Cut open connections"
  on, a connection already open to or from an address a list has just gained is cut within a
  minute (`cut.py`), and on a Sophos XGS taken out of the coprocessor with its state - or, where
  os-xgs-npu is installed with its "Cut in hardware" on and the lists block outbound too (Both
  ways), dropped on the coprocessor first (below). Where pf's open connections could not be read, that
  is said, and the address counts as just gained at the next run too;
- **JA4** - TLS connections whose client shows a listed fingerprint are cut, read from the
  Intrusion Detection's TLS log every two seconds (`ja4_cut.py`); the page lists the fingerprints
  seen, to find the one to list (those in the log's last 64 MB, since 2026-10-29);
- **what the IPS drops, blocked and cut for a while** (since 2026-11-19, tried on an XGS 3300: [What is
  tested](#what-is-tested)) - with "Block what the IPS drops" on (Settings; off by default), the source of
  each alert the Intrusion Detection logs as blocked on a connection it saw established - its IPS policy
  dropped what that address sent - goes into a list of the plugin's own, **IPS drops** (`blocklists_ids`),
  for "Keep an address" minutes after its last such drop (60 by default, 5 to 10080; a change applies to
  the addresses already held too), and leaves after. It is blocked by the plugin's rules like the other
  lists, in the Direction the page says. Where "Cut open connections" is on, the open connections of the
  addresses a reading has just entered are cut at once - their pf states, one by one - and on the
  coprocessor too where os-xgs-npu's Cut in hardware is on and Direction is Both ways (os-xgs-npu's "Cut
  what the IPS drops" cuts the dropped connection itself; this keeps its source out for a while);
  `cut.py`, every minute, hands an address back from hardware when it leaves. `ids_list.py` reads the
  Intrusion Detection's `eve.json` every three seconds through each minute, from where it stopped - after
  a rotation the old log's rest (`eve.json.0`) first, then the new one from its start; a log emptied in
  place, even grown again past where it stopped, from its start; a line not yet ended waits for its end -
  with the reader of `ja4_cut.py`, and writes one line in the system log a reading, however many entered:
  - *What enters*: only an alert logged as **blocked** - the IPS mode, Netmap or Divert; IDS mode logs
    none, and the tab says so - over **TCP**, on a connection Suricata saw **established**: its
    application protocol recognised (the alert's `app_proto`, which Suricata sets only once the stream is
    established, the handshake completed with the real address - a forged one never sees the answer;
    `stream.midstream` off, Suricata's default) and, where the alert carries its flow's counts, packets
    both ways past the handshake (2 to the server and 1 back at least). An alert's source can be forged,
    so a lone SYN - a scan's, or one sent with another's address - never enters, nor a blind ACK, nor a
    UDP or ICMP packet, nor one of Suricata's own decoder, stream and application-layer event rules
    (signature ids 2200000-2299999), which drop one packet, not a connection: os-xgs-npu's reasons. The
    address entered is the alert's source. At most 200 enter at a reading, the rest at the next.
  - *What never enters*: an address of the firewall's own - every interface's, IPv4 and IPv6, read from
    `ifconfig` (again before anything enters where the last reading is more than three seconds old, so an
    address PPPoE or DHCP has just given it is known; nothing enters where they cannot be read), its
    virtual IPs (a Proxy ARP one's whole network) and the external addresses of its 1:1 and outbound NAT -
    and loopback, multicast, unspecified, link-local, this network, reserved; what it depends on: its
    gateways and their monitor addresses (config.xml's, and a dynamic gateway's from `/tmp`), its DNS
    servers (config.xml's, `/etc/resolv.conf`'s, Unbound's forwarding and DNS over TLS servers) and its
    VPN peers (IPsec remote gateways, WireGuard endpoints, OpenVPN remotes; one named by its host name
    resolved every ten minutes); who manages it: an address with a connection open to its web GUI or SSH
    port, from pf's states read before anything enters (nothing does where they cannot be read); and what "Never block" holds, the owner's own
    addresses and networks.
  - *Outside addresses only* (on by default): nothing inside the firewall's own networks enters either -
    every network connected to it (each interface's address and prefix, IPv4 and IPv6: a LAN's /64, a
    public DMZ, WAN's own; a tunnel's far end), its delegated IPv6 prefixes, its VPN tunnel and remote
    networks, its static routes' networks, and the private ones - 10/8, 172.16/12, 192.168/16, the shared
    100.64/10, where VPN overlays live too, IPv6's unique local fc00::/7 - so a false alarm never cuts a
    device of the owner's off for the time set. Off, a device inside is blocked as well when the IPS drops
    what it sends. Every address held is checked again at a change of these settings and every third
    reading (what the firewall holds is read again once a minute, and before anything enters): one now
    among them leaves.
  - *Its table*: an external alias, as ThreatFox's, made by Apply while the setting is on and removed when
    it is off; the script puts the list into it (`pfctl -T replace -f -`) when it changes, and looks once
    a minute to put back what it lost. At most 10,000 addresses: past them, those dropped longest ago
    leave first. Turned on, nothing logged before is taken; turned off, or Block Lists off, every address
    leaves at the next run and the table is emptied. Its state - each address, when it was first and last
    dropped, until when it is held, the signature that dropped it last - is in
    `/var/db/os-blocklists/ids`: where `/var` is kept in memory, a reboot starts the list empty.
  - *The page*: the four settings in Settings; an **IPS drops** tab with how many are held, why nothing is
    entered where something keeps it, and a grid of the addresses - first and last drop, until when, the
    signature - each with a button to take it out now (where the minute's run is reading, it takes the
    request within seconds). The Lookup tab names the list (IPS drops) for an address it holds, and the
    Lists tab shows it beside the others;
- **DNS lists** - OPNsense keeps them itself, in Unbound DNS: Blocklists; the page shows them beside
  the others and links there;
- **web categories** (since 2026-11-19, on an XGS 3300 and an XGS 136 the same day: [What is
  tested](#what-is-tested)) - the categories of web sites of UT1, Université Toulouse 1 Capitole (its
  blacklists: gambling, phishing, proxies, advertising and some sixty more), chosen on the **Web
  categories** tab and blocked by DNS:
  - *Through OPNsense's own Unbound blocklist, the owner's settings untouched.* The plugin puts a
    handler, `blocklists_ut1.py`, beside OPNsense's own in `/usr/local/opnsense/scripts/unbound/blocklists/`,
    as Deciso's os-q-feeds-connector does with its own. OPNsense's `blocklists.py` (`configctl unbound
    dnsbl`) runs every handler there and merges what each gives into `/var/unbound/data/dnsbl.json`,
    which Unbound reads within a minute, without a restart. The handler gives one policy of the plugin's
    own beside the owner's: no setting or policy of Services: Unbound DNS: Blocklists is added, changed
    or shown there. The policy is for every client (no source network) and answers as a policy of
    Unbound DNS: Blocklists answers by default: `0.0.0.0`, with NOERROR - not NXDOMAIN. A name of UT1's
    means that name and every name under it, so each is given as a wildcard entry; a name two chosen
    categories hold is held once. The handler reads only what the plugin wrote, never stops OPNsense's
    update (a file missing or unreadable is left out, the rest given), and gives nothing once the plugin
    is off or removed.
  - *Where they come from, and their licence.* Each category is fetched by the firewall itself, over
    HTTPS with the server's certificate checked, from
    `https://dsi.ut-capitole.fr/blacklists/download/<category>.tar.gz` - a redirect followed only over HTTPS
    to a server of UT1's own domain, `ut-capitole.fr` (on 2026-12-26 it answered with one to
    `heimdall2.ut-capitole.fr`, which 1.0.4 to 1.0.6 refuse:
    [#37](https://github.com/AbdelmonemAwad/os-blocklists/issues/37)), and each download ended at five
    minutes whatever the server does (an alarm, and the answer read as it comes); the lists are UT1's, under the
    Creative Commons licence [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), credited on
    the page with a link to the licence. This project republishes none of them. The categories offered
    are those of `categories.json`, shipped with the plugin - each with a label and a description in this
    project's own words, UT1's default use (block or allow list) and its names, counted on 2026-11-19
    from each category's `domains` file - and those UT1's own catalogue, `global_usage`, adds where it can
    be read: the plugin fetches it once a day while a category is chosen. On 2026-11-19 UT1's site,
    under maintenance, answered its maintenance page for `global_usage` (the archives were served), and
    that page is not taken for a catalogue. Malware and phishing are one archive at UT1, the same file
    under its folder `phishing/`: chosen together, they are fetched once and held once.
  - *How big each is.* The page shows each category's names and the memory they would take in Unbound:
    an estimate, at about 820 bytes a name, as measured on an XGS 3300 with OPNsense 26.7.9
    (2026-11-19): Unbound held 265 MiB with Phishing and Malware's 241,045 names and 73 MiB with none,
    each 90 seconds after a restart (818 bytes a name); while it reloads a changed list it holds the old
    and the new for a moment (344 MiB at the peak, measured every second). The largest on 2026-11-19:
    Phishing and Malware 241,045 names (~189 MiB), the three Proxies 109,793 each, the same names
    (~86 MiB), Gambling 95,180 (~74 MiB), Job search 60,740 (~47 MiB), Shopping 36,964 (~29 MiB), Games
    33,715 (~26 MiB); most hold a few thousand or fewer.
  - *Adult is left out*: about 4.6 million names (UT1's own page, 2026-10-08), about 3.5 GiB held by
    Unbound's module - too much for a firewall. The page shows it greyed, with that reason; the model
    does not offer it, and `categories.py` and the handler refuse it whatever config.xml says. Any
    archive of more than a million names is refused too.
  - *Fetched as the lists are.* `categories.py` runs from cron every five minutes and checks each chosen
    category with UT1 as often as "Fetch the lists" says - every two hours by default - with
    If-Modified-Since (and If-None-Match where UT1 gives an ETag): unchanged, UT1 answers 304, which
    costs nothing and changes nothing. A changed one is unpacked - of the archive only its
    `<category>/domains` member, by that name, a plain file and only one, nothing written where the
    archive says; its names are written, lowercased and each once, into
    `/var/db/os-blocklists/categories/<archive>.domains`, and its bare IPv4 lines left out, as DNS
    cannot use them - and Unbound's blocklist is rebuilt once a run, only when something the handler
    reads changed. A rebuild counts as done when `dnsbl.json` says so, not when configctl answers
    (configctl gives up on its socket after 120 s and answers 0 while OPNsense's `blocklists.py` goes
    on, and `blocklists.py` leaves at once, writing nothing, while another update runs): the handler
    stamps its policy with the SHA-256 of its own source and of what it read, OPNsense copies the
    policy into `dnsbl.json` whole, and the script waits - 15 minutes at the most - while `blocklists.py`
    holds its lock, then reads that stamp; a rebuild not done, or done from an older state, is done
    again at the next run. The page's Apply runs it at once, in the background. A download that fails keeps the
    last good copy, and the tab says so; a category no longer chosen, or Block Lists turned off, is taken
    out at the next run. With none chosen the script contacts no one; on a firewall where none was ever
    chosen it makes nothing - no folder, no file - and once what was applied is taken out it writes
    nothing more (its folder, `/var/db/os-blocklists/categories`, keeps its lock file and its last
    state).
  - *Exceptions.* Names let through, each with every name under it: written into the policy's passlist
    as `(.*\.)?<name>$`, as Unbound's module matches it from the start of the name asked for, so
    `example.com` lets `www.example.com` through and not `example.com.evil.net`; a name an exception
    covers is not given to Unbound at all. As an allowlist in Unbound DNS: Blocklists does for its own
    policy, they apply to this plugin's policy only. They are the way to let a name of a category
    through: the Allow and Block buttons of Reporting: Unbound DNS do not work on one, as OPNsense
    looks for the policy among its own settings (Services: Unbound DNS: Blocklists), where this
    plugin's is not.
  - *Without Unbound.* Where Unbound DNS is off, the tab says the categories have no effect; nothing
    breaks, and they apply once it is on.
- **web policies by user** (since 2026-11-19, on an XGS 3300, an XGS 136 and a plain OPNsense since
  2026-11-20: [What is tested](#what-is-tested)) - web categories blocked for the users of a policy
  rather than for every client, by DNS and by the server name their TLS clients ask for, on the **Web
  policies** tab, with **Web policies by user** on (off by default):
  - *A policy* is a description, groups and users of User Identity (os-useridentity) and categories of
    UT1, as the Web categories tab offers them - Adult never. Several policies may hold one user: the user
    is blocked from the categories of all of them. The exceptions of the Web categories tab apply to every
    policy, by DNS and by server name, as to the categories for every client. A category a policy names
    and the Web categories tab does not is fetched as those are - by the firewall from UT1, as often as
    "Fetch the lists" says - and held for the policies' users alone; the Web categories tab marks it.
  - *Who, from User Identity.* A policy names User Identity's rows - its groups and its users - by their
    uuid, so a row renamed there stays the same row here. Who they are now is User Identity's own: its
    live map, `/var/db/os-useridentity/map.json` (each address with the user its domain controller last
    saw logging on from it), and what its directory said of each user's groups, `groups.json` - read as
    User Identity makes its own tables from them: a group row holds the users the directory put in that
    group, a user row that user. An address is held as the user User Identity maps to it now, with
    everything that reaches the firewall from it: the devices behind a router or NAT inside the network,
    the clients of a proxy or of a DNS forwarder, those of a laptop sharing its connection - all filtered as
    that user, from one logon of that user's there until User Identity ends the mapping (its lifetime, 8
    hours by default). User Identity marks an address shared only when a second user's logon comes from
    it, and the devices behind such an address make none: put routers, proxies, DNS forwarders and other
    machines that stand for many in User Identity's **Never map**. Held: an address mapped now, its expiry
    not passed; to one user - one User Identity marks shared, another user mapped to it within its lifetime
    (a terminal server, a runas), is held by no policy; through a row switched on there, User Identity
    installed and on. Never held, whoever logs on at it: an address of the firewall's own (every
    interface's, its virtual IPs, its NAT's external addresses - none at all where they cannot be read),
    and one it depends on - its gateways and their monitors, its DNS servers and Unbound's forwarding
    servers, its VPN peers given by address. Without User Identity, or with it off, no policy holds anyone,
    and the tab says why. Nothing of User Identity's is changed.
  - *By DNS.* `categories.py` (cron, every five minutes; the page's Apply at once) writes, for each
    archive a policy blocks and the categories for every client do not already, the addresses of the
    users it holds, and the handler gives Unbound a policy of its own for each archive and each family of
    address - its source networks those addresses, each an address of its own (/32, /128), as one policy
    of Unbound's takes networks of one family and one size: OPNsense's Unbound module decides a name for
    the most specific network first, so a user's address is decided by the user's policy before the policy
    for every client and before an owner's policy for a larger network. Users of the same categories share
    one policy, so a name is held once for all of them, not once a user. Unbound's blocklist is rebuilt
    only when those addresses change; a mapping reaches it within about six minutes - the run, then
    Unbound's own minute - and leaves it the same way. The policies answer as the one for every client:
    `0.0.0.0`, NOERROR. Every one carries the stamp of the rebuild, and a rebuild counts as done only when
    all of them carry this one; their ids share the first four parts of the one for every client's,
    `f188da6c-137b-41dd-b504-`. Unbound knows a client by the address its query comes from, so by DNS a
    policy holds only a client that asks Unbound itself. Domain members usually ask their domain
    controllers, which ask the firewall for the rest: Unbound then sees a domain controller's address,
    which User Identity never maps, and no policy holds those members by DNS - the cut by server name
    still does. To have them filtered by DNS too, point their DNS at the firewall (DHCP's DNS server, or
    their own setting) and forward the domain, the `_msdcs` zone of its forest and its reverse zones to
    the domain controllers in Unbound DNS: Query Forwarding. The tab says so under By DNS, and warns where
    User Identity names domain controllers and no entry of Query Forwarding - nor Use System Nameservers -
    goes to any of them.
  - *By server name.* `sni_cut.py` reads the Intrusion Detection's TLS log, `eve.json`, every two seconds
    through the minute: Suricata writes a `tls` line for each TLS connection it sees, with the name the
    client asked for (SNI) where its TLS log carries it - in Services: Intrusion Detection:
    Administration, advanced mode, **Enable eve TLS logging**, and `sni` among **Eve TLS custom logging**
    (with `ja4` there too where JA4 fingerprints are cut), which overrides extended where it is set, or
    **Eve TLS extended logging**, which writes every connection's certificate fields as well. The plugin
    turns none of them on; the tab says what is missing, `sni` in custom first. Either way the log keeps
    the server names of every client, in a policy or not, for as long as the Intrusion Detection keeps its
    logs - with User Identity's history kept, a record of where each user went; the plugin itself writes
    a user's name only where User Identity's Log user names is on. IDS mode, which only listens, is enough, on the interface the
    users are on, where Suricata sees their own addresses, before NAT. OPNsense's default for the
    Intrusion Detection's **Interfaces** is WAN alone: there it sees a user's IPv4 connection after
    outbound NAT, from the firewall's own address, which no policy holds, and cuts none of them (IPv6, not
    translated, it still sees as it is). The tab says so where every interface it listens on leads to a
    gateway - WAN, one with a gateway set, one taking its address by DHCP or PPPoE - and outbound NAT is
    not off; and the cut's line says so where the IPv4 TLS lines read since the settings last changed come
    only from the firewall's own address, twenty or more and none from a client's. For a line whose client a policy
    holds, the name and each name above it are looked up in that policy's categories; where one holds it
    and no exception covers it, the connection's pf states are killed by id - those of its two ends, made
    no later than the line, as for a JA4 fingerprint - and, where os-xgs-npu is installed, it is dropped
    on the coprocessor first (`hwdrop.drop_ends`, as `ja4_cut.py` calls it, with its deadline). A client
    that tries again is cut again, a moment after its handshake each time. One line in the system log for
    each connection cut, under `blocklists-sni`: the policy, the client's address and port, and the name -
    the user's name only where User Identity's own **Log user names** is on. At most 200 connections are
    cut at a reading, the rest at the next. Turned on, or the TLS log given the server name, it begins at
    the log's end: nothing logged before is cut.
  - *Never cut:* a line older than the user's mapping - the address may have been another's then - or
    with no time; an address User Identity does not map, marks shared or maps to a user no policy holds;
    and a connection with an end that is the firewall's own - so a connection to its web GUI or SSH is
    never cut, and a cut locks no one out. What else an address has open does not matter: a user with the
    web GUI or SSH open is cut like any other, since any client may open a connection to those ports.
  - *The page.* The Web policies tab: the switch, with its Apply; how many addresses the policies hold
    now; what the last run gave Unbound for them - its addresses, and the entries and the memory they
    take there, an estimate - and the cut by server name's last line; a grid of the policies, each edited
    in its dialog, with the addresses it holds now and the connections cut for it. Counts only: no user's
    name and no address of a user is shown on the tab or given to the page by the status script. The
    dialog lists User Identity's groups and users by name, and a policy's count of addresses now tells
    whether its users are logged on - for a policy of one user, whether that user is - which whoever may
    see Block Lists then sees: the page's privilege and the tab say so. The Lookup tab names, for a name, the web policies by user that hold it,
    never their networks.
  - *Off.* Turned off, or Block Lists off, the next run of `categories.py` takes the users' policies out
    of Unbound's blocklist and deletes a category no other policy or the Web categories tab chooses;
    `sni_cut.py` reads nothing more and, turned on again, begins at the log's end. Never turned on, it
    makes nothing.
- **Lookup** (since 2026-11-19) - a name or an address in, every place of these lists that holds it out
  (`lookup.py`, read only): for an address, each of the plugin's pf tables that holds it (`pfctl -t
  <table> -T test <address>`); for a name, the web categories applied that hold it or a name above it,
  with the exception that lets it through, and Unbound's own blocklist data - `dnsbl.json`, searched where
  it lies, never loaded whole - each entry for the name, or for a name above it where that entry is a
  wildcard one: for the web categories' policy, the entry and whether an exception lets the name
  through - and since 2026-11-19 for the web policies by user the same, named so once, never their
  networks, the addresses of users; for a policy of Unbound DNS: Blocklists, only that it holds the name, and its description -
  not its networks, its lists, its entries or its allowlist, since the tab is open to whoever may see
  Block Lists, who need not be allowed to see Unbound's settings. A name is not resolved, and not looked
  up in pf's tables, which hold addresses. What is looked up is checked twice before anything runs - by the page's controller and by
  the script: a host name, or an IPv4 or IPv6 address, nothing else.
- **the tabs** (since 2026-11-22) - each says in one line what it shows; what its columns and parts mean is
  in its full help - the switch at the end of that line, or the form's own, which stays in step with it,
  on Web categories and Web policies - and the credit of UT1's categories and its licence stay in view.
  An empty grid says why it is empty and what to do: no web policy, Block what the IPS drops off (or no
  address held yet while it is on), no fingerprint seen.

The page is under **Firewall**, beside Aliases and Rules (under **XGS** when os-xgs-npu is installed): it
writes the one and adds to the other, and it is not for XGS appliances only.

FireHOL's level 1 is left out of the catalogue on purpose: it carries the private networks
(RFC 1918's 10/8, 192.168/16 ...), and blocked both ways it would cut a firewall off its own LAN.

The `blocklists_` prefix is reserved for the plugin: it makes and owns `blocklists_<id>` for each list
of `feeds.json` and `blocklists_countries`, and an alias of the owner's by one of those names is
rewritten or removed by its next Apply; one by another `blocklists_` name is left alone (until
2026-10-29 every `blocklists_*` alias was blocked, cut and removed as the plugin's).

## Beside os-xgs-npu

`cut.py` and `ja4_cut.py` came from os-xgs-npu (`scripts/xgs/lists_cut.py`, `scripts/xgs/ja4_cut.py`),
which has not been changed: they still run where it is installed, for the lists and fingerprints
XGS: Settings names. Here, a list or a fingerprint named there is left to os-xgs-npu, so nothing is
cut twice; everything else is this plugin's.

**Cut in hardware too** (since 2026-11-16). Where os-xgs-npu is installed
(`/usr/local/opnsense/scripts/xgs/hwdrop.py` is there), `cut.py` and `ja4_cut.py` call its hardware
drop before they kill the pf states, as its own `lists_cut.py` and `ja4_cut.py` do: `cut.py` once a
run with every list's new entries (`hwdrop.drop_addresses`), `ja4_cut.py` once a reading with each
cut state's ends and protocol (`hwdrop.drop_ends`). With XGS: Settings "Cut in hardware" on, the
coprocessor drops those connections at once, both ways, and keeps them dropped while their senders
go on sending (they leave it about 20 seconds after their frames stop, as os-xgs-npu measured); off,
or with no driver table, it drops nothing and says 0. `cut.py` drops in hardware only while the lists
block outbound too (Both ways): under Inbound only the rules let such a connection out, and it would
stay dead on the coprocessor - its pf state is killed as before, and the connection made again goes
through. A connection dropped there is handed back to the host when its address leaves every watched
list - an entry a list loses, a list unchosen or no longer watched, the plugin turned off - by
`hwdrop.release_addresses` (os-xgs-npu since 2026-11-18, released in 0.2.0-alpha.1), at the next run of
`cut.py`; pf then decides its frames again. An entry another watched list still holds is left as it is,
and a hand-back left at its deadline is tried again at the next run. With an os-xgs-npu older than that, it is not handed back
by address: it ends when its sender stops, or is handed back on XGS: Offloaded Flows. The hardware
step has 5 seconds, and they are a hard limit (since 2026-11-17): it
runs in a thread of its own, and at 5 seconds the pf cut goes on whatever the step is doing. The step
is told to stop and ends at the next connection it looks at, writing no verdict after that - or, if
a call into the driver never returns, with the process. How many it dropped is then not known, and
the summary, the message and the system log say "unknown". The flow-table lock it may hold goes
with the process; the page place it shares with os-xgs-npu's other readers is put back by the step
as it ends, or, if the process ends first, stays until the next reading puts it back. While a step
left at its deadline still runs, no second one is started beside it (`ja4_cut.py` reads every two
seconds). Before, a real-time timer stopped the step, and the pf cut could wait well past the 5
seconds for a driver call to end. The module is loaded from os-xgs-npu's place, not copied, and only
when there is something to cut; the count is in the summary, the page's "Open connections" line (for
`ja4_cut.py`, the JA4 tab's "Last run" line) and the system log (`N connections dropped in
hardware`). Without os-xgs-npu nothing changes.

## Not yet, and why

- **what the IPS drops is entered by the alert, not by the connection** - an address enters for any TCP
  alert logged as blocked on a connection Suricata saw established, whatever the rule; a rule of the
  owner's that drops too eagerly blocks its sources too, for the time set ("Never block" keeps an address
  or a network out). A drop on a connection whose application protocol Suricata does not recognise
  (`app_proto` absent or `failed`), or before the connection is established - a scan's SYN - never enters:
  the price of keeping a forged source out. Suricata's own event rules and UDP and ICMP are left out, and
  the owner's own networks by default; the rest is the rules' to decide. The list is not kept across a
  reboot where `/var` is in memory.

- **a QUIC or DTLS client's JA4** - only a TLS client over TCP (`t...`) is cut: `ja4_cut.py` reads
  the Intrusion Detection's `tls` lines, and a QUIC (`q...`) or DTLS (`d...`) client's fingerprint
  is not among them. Since 2026-10-29 the field takes `t` fingerprints only; before, such a one was
  taken and never matched.
- **the command line's apply writes the aliases only** - `configctl blocklists apply` is the first
  step of the page's Apply, which then reloads the filter (`configctl filter reload skip_alias`), its
  template (`configctl template reload OPNsense/Filter`) and the aliases (`configctl filter
  refresh_aliases`), and runs the cuts once (`configctl blocklists cut`, `configctl blocklists ja4`).
  From a shell, run those after it, as the tests below did.
- **a fingerprint listed as the Intrusion Detection begins to log JA4** is watched from the next
  minute: until then the minute's watch has found nothing to read and ended. Listed while the
  Intrusion Detection already logs JA4, it is watched within two seconds - since 2026-10-29 the watch
  goes on through the minute with nothing listed; before, a fingerprint listed during the minute waited
  for the next one. Not yet tested.
- **a LAN with a router behind it has no "from inside" rule** - an interface a gateway is on is not
  taken for inside, so a LAN whose router to further inside networks is a gateway in System:
  Gateways is left out too. OPNsense 26.7's "Upstream Gateway" mark cannot tell that router from a
  WAN's gateway: it is off unless ticked, a WAN on DHCP never has it, and a gateway without it still
  becomes the default route when no marked one is up. The test is this wide because the narrower one
  before it, the filter's own gateway for each interface, took a WAN for inside until 2026-11-17 -
  one whose gateway rules are Disabled, whose gateway is switched off or left to auto-detect, or one
  on DHCP without its lease and with a static IPv6 address - and the rule then blocked what came in
  on it to the firewall's own address, were that address listed. That LAN's devices are still
  blocked by the outbound rule; they are logged only as "Log blocked packets" says, and behind NAT by
  the firewall's WAN address.
- **the aliases outlive the plugin** - removed, it leaves them in Firewall: Aliases, blocking nothing,
  and OPNsense goes on fetching their lists; turn Enabled off and Apply before removing it
  ([Installation](#installation)).
- **no list is dropped in an XGS's hardware** - the coprocessor holds no address list of its own to
  block by (os-xgs-npu's hardware-drop research, issue 519); a cut connection is taken out of the
  coprocessor with its state, and with os-xgs-npu's "Cut in hardware" on and outbound blocked too
  (Both ways) it is dropped there first ([Beside os-xgs-npu](#beside-os-xgs-npu)) - a connection,
  not the list.

- **web categories are DNS only** - a client that asks another resolver than the firewall's Unbound, or
  uses DNS over HTTPS or over TLS, is not filtered by them (the category DNS over HTTPS lists public DoH
  services, to block that way round), and neither is a connection made straight to an address, HTTPS by
  IP among them. UT1's `urls` and `expressions` are not used: DNS cannot. The categories are UT1's, as
  UT1 publishes them, and are not checked here; UT1 asks that its categories be chosen, not all blocked
  at once. One policy for every client, and per user since 2026-11-19 (web policies by user, above, by
  server name too); per network it is not offered here - a policy of Unbound DNS: Blocklists takes source
  networks.
- **a web policy by user is as sure as User Identity's map** - it holds the addresses User Identity maps
  to its users, and User Identity maps the address its domain controller saw a logon from: a device's
  other address - its IPv6 address where the logon came over IPv4 - is not the user's here, and asks
  Unbound as any client does. An address that stands for many is held as the user mapped to it, and all
  behind it is filtered as that user: one domain logon at the console of a router, a proxy, a DNS
  forwarder or a laptop sharing its connection inside the network maps it, and the phones, guests and
  other users behind it make no logon that would mark it shared - so put such machines in User
  Identity's Never map. The firewall's own addresses and those it depends on (its gateways, DNS servers,
  Unbound's forwarding servers and VPN peers) are never held; a terminal server User Identity marks
  shared is held by no policy. A mapping holds until User Identity ends it (its lifetime, the MAC check,
  Forget all): an address handed on to another device meanwhile is still the user's, here as in User
  Identity's own tables.
- **by DNS, a web policy holds only a client that asks Unbound itself** - Unbound sees the address a query
  comes from. In an Active Directory network the members usually ask their domain controllers, and
  Unbound sees those, never the user: such members are filtered by server name alone until their DNS is
  the firewall, with the domain's zones forwarded to the domain controllers (above). A client that asks
  another resolver, or uses DNS over HTTPS, is not filtered by DNS either.
- **web policies by DNS take about six minutes** - `categories.py` gives Unbound the users' addresses
  at its run, every five minutes, and Unbound reads its blocklist within a minute; a user who has just
  logged on is filtered by server name within seconds, by DNS within minutes, and an address that has
  just left the map the same way round - on the second XGS 3300 a client's /32 reached `dnsbl.json` 87 to
  155 s after the logon, and the client's first 0.0.0.0 came 284 to 298 s after it (2026-11-20 to
  2026-11-29). A name Unbound cached before the user's policy was loaded still resolves for that user
  until its time to live ends - at least 2 minutes on the XGS 136 (2026-11-22); a name asked after it is
  not served from the cache, and the cut by server name covers the cached one. Each change rebuilds
  Unbound's whole blocklist - the owner's lists from its cache - and Unbound loads it whole: on a busy
  morning of logons, a rebuild every five minutes at the most. On the second XGS 3300 (2026-11-20), with a 9 MiB blocklist, a rebuild took 1.0 to
  1.6 s, its process 0.99 to 1.54 s of processor time and 108 to 143 MB at its peak.
- **the memory of a web policy by user** - each of their policies holds every name of its archive again,
  one entry a name for each family of address that has users: Phishing and Malware for users on IPv4 and
  on IPv6 is that category's names twice more. The page counts the entries and estimates their memory at
  the bytes a name measured for the policy for every client, about what a second entry takes too: on the
  XGS 136 (2026-11-29), Gambling for one user on IPv4 raised Unbound's memory by 79,996 KiB, and the same
  user's IPv6 address by 82,624 KiB more (the page's estimate 74 MiB a family). Measured once for a
  category no policy for every client holds: on the second XGS 3300 (2026-11-20), Gambling for users on
  IPv4 - 95,180 entries, 74 MiB as the page estimated - raised Unbound's memory by 76 MiB (72,680 to
  150,436 KiB), and the rebuilds of the hours after it left it between 104 and 215 MiB. And OPNsense's
  Unbound module never caches a name its blocklist holds, for any client (`no_cache_store`), so a
  category of a policy loses Unbound's cache for every client, as one for every client does. It matches
  A, AAAA, CNAME and HTTPS queries only.
- **the time of a web policy by user** - at every query of a name a policy holds, whoever asks, OPNsense's
  Unbound module tries that policy's addresses one by one: on a desktop computer about 0.3 ms at 1,000
  addresses, 0.7 ms at 2,048 and 21 ms at 65,536, for each policy tried - not measured on a firewall at
  those counts. On the second XGS 3300 with one address in a policy (2026-11-20), a client's query of a
  held name was answered in 2.7 ms, the median of 20, and of a name no list holds in 2.5 ms (1.9 and
  1.9 ms on 2026-11-22). So a policy gives Unbound 2,048 addresses at most for a category and a family,
  the lowest; the others are held by the cut by server name alone, and the tab says how many.
- **by server name: what TLS shows in the clear** - QUIC (HTTP/3) is not in the Intrusion Detection's
  TLS log, and a client that hides its server name (Encrypted Client Hello) shows only its outer name; a
  browser on QUIC falls back to TLS where UDP 443 is blocked. Only TLS over TCP is cut, and only where
  Suricata sees the users' own addresses. A connection is cut within about two seconds of its line in
  the log, after its handshake, so what it carries in those seconds passes.
- **an owner's allowlist does not let a policy's name through for its users** - a user's address is
  decided by the user's policy first, the most specific network; a name an allowlist of Unbound DNS:
  Blocklists lets through for the user's network is still blocked for the user - except where the
  owner's own policy holds the exact name asked for: Unbound decides the name asked for before any name
  above it, so where the owner's policy lists `cdn.social.example` itself and its allowlist lets it
  through, it passes for the user too, though the user's policy blocks `social.example` and every name under it. The exceptions of
  the Web categories tab are the way, for every policy at once; a policy has no exceptions of its own.
- **an exception can let a name through an owner's broader wildcard** - Unbound's module decides at the
  first entry it meets, the name's own first and then each name above it: where a category holds
  `www.example.com`, an exception is `a.www.example.com` and one of the owner's policies holds all of
  `example.com`, the category's entry and its exception let `a.www.example.com` through before the
  owner's is reached. That is OPNsense's matching; a name an exception covers is not given to Unbound,
  which keeps every other case to the owner's policies.
- **the memory a category takes** is an estimate of 820 bytes a name, from the largest category allowed,
  Phishing and Malware's 241,045 names: 818 bytes a name on an XGS 3300 and 809 on an XGS 136
  (2026-11-19, [What is tested](#what-is-tested)). For any other category it is that estimate, not a
  measurement.

## What is tested

On the second XGS 3300, 2026-10-22, from a copy in `/tmp`, nothing installed and config.xml not
written:

- every PHP file and the rules hook pass `php -l`; both Volt templates compile;
- `status.py` reads the configuration and pf's tables: no list chosen, the catalogue, Unbound;
- `cut.py` (its state pointed at `/tmp`): "no list watched";
- `ja4_cut.py`: its settings read ("Intrusion Detection is off" there), and `--seen` listed the
  fingerprints in the log, the most frequent first;
- the rules hook, called as a filter reload calls it: no rule, as no list was chosen.

On the first XGS 3300, 2026-10-25, OPNsense 26.7.7 with os-xgs-npu installed, before the release:

- installed by `install/install.sh`: rc 0, its PHP passing `php -l` in the installer;
- the page opened in the browser, its summary cards reading the status;
- its menu place: under **XGS** with os-xgs-npu installed; in its own section, **Firewall**, when
  os-xgs-npu's menu file was set aside, and back under XGS when it was put back (`place-menu.sh`).

On a plain OPNsense 26.7 in qemu, 2026-10-29: the nano image with nothing of os-xgs-npu on it, its
WAN reaching the internet. Three lists - Spamhaus DROP, Feodo Tracker and CINS Army - were chosen
through the plugin's model and applied with `configctl blocklists apply`, then the filter was
reloaded and the aliases refreshed.

- **The package.** `os-blocklists-1.0.0.pkg` and `SHA256SUMS` were fetched from the release and the
  sum checked OK. `pkg add` returned 0, and the page is under Firewall > Block Lists.
- **The aliases.** apply answered `blocklists_spamhaus_drop: added`, `blocklists_feodo: added` and
  `blocklists_cins_army: added`, and all three are in config.xml.
- **The lists fetched.** OPNsense filled the tables: CINS Army with 15,000 entries, Spamhaus DROP
  with 1,758 and Feodo Tracker with 1, the day's list.
- **The rules.** pf holds `block drop in quick inet from <blocklists_...>` and `block drop out quick
  inet from any to <blocklists_...>` for each list.
- **A cut.** Three states were open to the host's web server. Its address was added to the Feodo
  table, as a list gaining it would, and `cut.py` was run: it found 1 new entry and cut the 3 open
  connections, and none were left. The log reads `blocklists_feodo: 1 new entry of 2, 3 open
  connections cut`.

On two machines in qemu the same day, plain OPNsense 26.7.7 - the first updated from 26.7 -
the second a copy of the first, joined by a cable of
their own. Intrusion Detection ran on the first in IDS mode, only listening, on that cable, its eve
TLS log carrying the JA4 field. It was set through its own model and applied as its page's Apply
does (the template, the rules installed, the service started). The second machine opened TLS
connections to the first one's web server.

- **The fingerprints seen.** `ja4_cut.py --seen` listed two from the second machine: `fetch`'s,
  over three connections, and `openssl s_client`'s, over one.
- **A JA4 cut.** A TLS connection was held open by `openssl s_client`, its request sent 12 s after
  the handshake. Not listed, it was answered (`HTTP/1.0 200 OK`). Then s_client's fingerprint,
  `t13d301100_1d37bd780c83_8e6e362c5eac`, was listed through the plugin's model and the page's
  Apply. The next such connection was cut 2 s after its handshake by the job that reads the log
  every two seconds - the system log names the fingerprint and the connection, `cut (1 state)` -
  and its request was never answered. Once the fingerprint was removed and applied again, the
  connection was answered again.

Written after the tests above (2026-10-29), and tested in part that evening, below: only the plugin's own
alias names taken for its own; a list watched again cutting what it names, and its snapshot written only
when its table changed; the JA4 watch going on through the minute with nothing listed, the log read a
line at a time, and the field taking `t` fingerprints only; the checks before the copy; and the removal's
stopping of a running cut, its deleting of the state and its emptying of stale tables.

1.0.1's branch, run on 2026-10-29 in qemu on OPNsense 26.7.7, before its release commit, with the
second machine's connections:

- **Only its own aliases.** An alias the plugin does not own, beside its own: after the rules hook
  and after Apply it was still in config.xml, and no block rule named it.
- **A list chosen again.** Feodo, unwatched and watched again: `blocklists_feodo: 1 new entry of 1,
  0 open connections cut` - no connection to its address was open, so there was nothing to cut.
- **JA4 through the minute.** With nothing listed the watch went on running, at 19:49:00 and again at
  19:49:25; a fingerprint listed in the middle of the minute was cut at once, its one state with it.
  Apply's own answer just after the listing still read `cut by TLS fingerprint: no fingerprint
  listed`.

On the second XGS 3300 on 2026-11-16 (22:00-22:12 UTC), Feodo Tracker chosen with its log on and the
general logging off: the inside rule first among the plugin's and logged; a connection from the XGS
136 behind it to a test address put into Feodo's table blocked where it came in, the line naming the
136's own address, not the WAN's; os-netreport's alert and its infected.json entry from it. That day
Feodo Tracker held one address (the first reading), so the rule rarely fires. The rule was floating
then. Before release 1.0.3, on 2026-11-17 on the second XGS 3300 (vendor version 22), OPNsense 26.7.9 with
os-xgs-npu's main and the files of [#15](https://github.com/AbdelmonemAwad/os-blocklists/pull/15)'s branch: the "from inside" rules on the inside interfaces only
(11:18 UTC, Feodo Tracker chosen) - `rules.debug` carried them on those, and not on the interface with the
default route nor on the one a lab gateway is on - and UDP at 200 Mbit/s to an address put in a list and
then taken out - dropped in hardware at the cut, and handed back within 5 s
([1.0.3's notes](https://github.com/AbdelmonemAwad/os-blocklists/releases/tag/v1.0.3)). Not in that run: an interface left out because it is on DHCP or the like, or virtual;
the hardware drop's Inbound only and its deadline; and the fetch frequency written at an install or update
(`fetch-frequency.php`).

Its table drives os-netreport's alert and os-portguard's isolation: OPNsense fetches an alias's URL
without checking the server's certificate unless "Check certificate of aliases URLs" is on
(Firewall: Settings: Advanced), and takes any answer of the server's as the list - turn it on where a
command-and-control list is chosen. ThreatFox's list is fetched by the plugin itself, the server's
certificate always checked, and an answer that is not an export is never taken for one.

ThreatFox (2026-11-17) is tested by the checks, and without a key on a firewall before release 1.0.3
(below) - not against abuse.ch, which needs a real key. `tools/test-threatfox.py` reads a recorded sample of ThreatFox's CSV export,
made up from documentation addresses, and runs `threatfox.py` with stand-ins for abuse.ch's server,
pfctl and the system log: the export read zipped or not, by the line naming its columns or by their
places; abuse.ch's pace over two days; 401, 403 and 429, an empty or broken file, a download cut off,
too large or too slow, pfctl refusing the list - the last list kept; the key unset, the list not
chosen, its alias missing - nothing sent; a reboot - the table filled again without a fetch; the key in
no answer, file or log line. `tools/test-threatfox.php` runs apply.php's alias and Remove the key with
OPNsense's classes stood in for, `tools/test-status.py` the page's line and the key's field, and
`tools/test-rules.php` its rules. Each part was undone or broken in a copy of the tree, and a test
failed for each (71 mutations). Before release 1.0.3, on the second XGS 3300 on 2026-11-17 (11:14 UTC),
with no key saved: Apply answered `blocklists_threatfox: no abuse.ch Auth-Key saved - not made, nothing
fetched` and made no table, and `threatfox.py`, run by itself, said `no abuse.ch Auth-Key saved: nothing
fetched` ([#15](https://github.com/AbdelmonemAwad/os-blocklists/pull/15)). Not tried on a firewall: a real key - its answers are held by
the tests' recorded sample - and so the two exports' names and layout as abuse.ch serves them, the answer
to a refused key, and the table and the inside rule with ThreatFox's addresses; and the page and its key
field.

Still not tested: the snapshot written only when its table changed, the log read a line at a time,
the field refusing all but `t` fingerprints, the checks before the copy, and the removal's stopping of a
running cut and its emptying of stale tables. Its deleting of the state ran on the second XGS 3300 on
2026-11-20 and 2026-11-22: `install/uninstall.sh` left no `/var/db/os-blocklists` (below).

Tested by the checks against stand-ins for OPNsense and pf (2026-12-27), and most of it on two firewalls since
(below): what an Apply says of a filter reload that did not load and of a list pf did not take (`tools/test-apply.php`,
`tools/test-page.py`); a setting another page saves meanwhile (`tools/test-threatfox.php`,
`tools/test-refresh.php`); the rules and tables an installation and a removal leave in pf
(`tools/test-install.py`); the cut looking again where pf's states could not be read
(`tools/test-hwdrop.py`); what was asked of abuse.ch remembered through a restart and a full disk
(`tools/test-threatfox.py`); the web categories' choice kept up to date while the self-check holds them off
(`tools/test-categories.py`, `tools/test-policies.py`); and a clock ten years ahead, or behind, until it is
set (`clock.py`): what was fetched, or dropped by the IPS, while it was ahead is taken for the moment it is
set, so ThreatFox's list and the web categories go on being fetched, and an address is let go after its time
(`tools/test-threatfox.py`, `tools/test-categories.py`, `tools/test-ids.py`).

On an XGS 3300 with OPNsense 26.7.11, on 2026-12-28, beside 1.0.7 and with the page's own buttons: an Apply whose
rules pf refused said so in red while the 15 rules of before stayed, and the next one loaded them; one with configd
stopped said that the settings could not be applied; a list of 15,000 addresses pf had no room for was said to be
without its addresses, and had them once there was room; a web category taken out while the self-check held them off
stayed out; what another page saved while an Apply wrote the aliases was kept; the web categories' last checks,
written five years ahead, were today's after a run; and the removal while pf refused its rules named the 15 rules
left and exited 1, where the one after it left none. On an XGS 136 the same day: the refused rules, configd stopped,
the page, and what the block, the cut and the web categories rely on in pf and in Unbound (`tests/behaviour/`). Not
run on a firewall: ThreatFox, which needs a key; pf's states that cannot be read; configd coming back late; a full
disk.

The web categories and the Lookup tab (2026-11-19) are tested by the checks, and the same day on an XGS
3300 and an XGS 136 with the firewall's own fetch of UT1 (below). `tools/test-categories.py` runs the handler against a copy of OPNsense
26.7.9's `BaseBlocklistHandler` and of the part of its `blocklists.py` and Unbound module that merges and
matches the policies: one policy, wildcard entries, bare IPv4 lines, comments and blank lines left out,
each name once, the exceptions anchored (`example.com` passes `www.example.com`, not
`example.com.evil.net`), adult refused though the handler's file names it, a file missing, a folder or a
link left out and the rest given; and `categories.py` with a stand-in for UT1's server: an archive's
member taken by its name only (links, folders, paths that climb out, a second copy refused), the
conditional request (304: Unbound's blocklist not rebuilt), malware and phishing one download, adult
never fetched though written into config.xml by hand, the last good copy kept on a failure, a category
unchosen and Block Lists off taken out, a rebuild that did not happen tried again. `tools/test-lookup.py`
answers three questions - a name a UT1 category holds, an address in a listed table, a name in
nothing - and refuses shell metacharacters, a name with spaces and an empty one; `tools/test-categories.php`
runs the model's field and masks. After a review the same day the checks also run: a rebuild counted
done only by the stamp in `dnsbl.json`, against a stand-in of `blocklists.py` that runs the handler -
configctl answering while it goes on, a rebuild longer than the timeout, one of an older state, one that
wrote nothing, a new handler after an install; the removers' own loop with `lockf`, configctl and the
files stood in for - a rebuild running that writes the policy back, ones that leave at once; a download
that trickles, one that never answers, redirects to plain HTTP or another host; a category only UT1's
catalogue holds, that catalogue lost; nothing made or written with none chosen; the Lookup tab showing a
policy of the owner's by its description only; and every text the page is given a catalogued msgid
(`tools/check-strings.py` reads the scripts, the PHP and `categories.json` too). The handler's stamp
was also run through OPNsense 26.7.9's own `blocklists` package and Unbound module (not in this
repository): it reaches `dnsbl.json`, and matching is unchanged. The counts of `categories.json` were
read on 2026-11-19 from the archives UT1 served that day; Gambling, counted again from its archive
(448,522 bytes, 2026-11-18 21:50 UTC), holds 95,180 distinct names - none under another of them - and
14 bare IPv4 lines: UT1's page gave 46,123 on 2026-10-08, when its `domains` file was about half the size
(865,619 bytes in a mirror of 2026-10-12, 1,665,954 now).

On an XGS 3300 and an XGS 136, 2026-11-19, OPNsense 26.7.9 with Unbound DNS as the
resolver and no blocklist policy of its own, the files of [#17](https://github.com/AbdelmonemAwad/os-blocklists/pull/17)'s branch over release 1.0.3 (config.xml, the
configuration backups and Unbound's `dnsbl.json` kept first and put back after - config.xml as before,
the backups as many as before, no `dnsbl.json`, as there was none):

- Gambling chosen and applied from the firewall's own fetch of UT1 in 4 s (10 s on the XGS 136):
  95,180 names in `dnsbl.json` under the policy "Block Lists: web categories (UT1)" beside Unbound's
  own; a name of it and a name under it answered 0.0.0.0, a name in no category its real address.
- `pokerstars.com` in the exceptions: it and `www.pokerstars.com` answered their real addresses,
  `bet365.com` still 0.0.0.0, and the excepted name not given to Unbound (95,179 names).
- Unbound's own blocklist rebuild (`configctl unbound dnsbl`, as its page's Apply runs it): the
  policy kept.
- The Lookup tab, through its configd action: an address in a Spamhaus DROP network - the table
  that holds it; `www.bet365.com` - Gambling as a name under `bet365.com`, and the web categories'
  policy in Unbound's data; `pokerstars.com` - Gambling, let through by its exception, and in no
  policy; `opnsense.org` - nowhere; `a;id`, `x y` and an empty one refused. On the page (Arabic and
  English): the same answer for `www.bet365.com`.
- Malware chosen (241,045 names, one archive with Phishing): applied in 7 s. Unbound's memory, each
  90 seconds after a restart of Unbound: 265 MiB with it and 73 MiB with none on the XGS 3300 (818
  bytes a name), 242 MiB and 52 MiB on the XGS 136 (809 bytes a name); a reload of the same data
  peaked at 344 MiB on the XGS 3300, sampled every second. `bet365.com` was blocked under Malware
  too: UT1 lists it there as well.
- Categories turned off: their names answered their real addresses again, and the policy left
  Unbound's data.
- The page: the Web categories tab with 64 categories to choose, each with its names and memory,
  Adult in the table, greyed, "cannot be chosen" with its reason, Apply and its last run. Found
  there and changed in that branch: the memory estimate (527 bytes a name, measured on a PC) now the
  firewall's 820; Adult's reason cut by the grid's one line - wrapped; a Latin comma in the Lookup
  tab's Arabic - one translated format. The JA4 card's text ("cut by TLS fingerprint: ...") reaches an
  Arabic page in English: from release 1.0.3's `ja4_cut.py`, not changed here.

Not tried on a firewall: a removal of the plugin by the package with categories applied, and by
`install/uninstall.sh` with the policy for every client applied - the checks run the removers' own loop.
`install/uninstall.sh` ran with a web policy by user applied, a category for its users, on the second XGS
3300 on 2026-11-20 and 2026-11-22, leaving no policy of the plugin in `dnsbl.json`, and again on
2026-11-29 (below).

| Web categories (Arabic) | Lookup (Arabic) |
| --- | --- |
| ![The Web categories tab, in Arabic](docs/images/categories/categories-ar.png) | ![The Lookup tab, in Arabic](docs/images/categories/lookup-ar.png) |

In English: [Web categories](docs/images/categories/categories-en.png),
[Lookup](docs/images/categories/lookup-en.png).

What the IPS drops (2026-11-19) is tested by the checks and on a firewall. `tools/test-ids.py` runs `ids_list.py` against an `eve.json` written as Suricata writes its alerts, with
pf (its table and states), `ifconfig`, `/tmp`'s gateway and prefix files, `resolv.conf`, name resolution
and the system log stood in for: a TCP drop's source on an established connection in, IPv4, IPv6 and
IPv4-mapped; a lone SYN, a blind ACK, a connection whose protocol was not recognised or with packets one
way only, UDP, ICMP, Suricata's event rules and IDS mode's alerts out; the firewall's own addresses
(interfaces, a CARP address, a virtual IP, a Proxy ARP network, 1:1 and outbound NAT, loopback's), an
address given to it seconds before, its gateways and monitors, its DNS servers, its VPN peers (one by host
name), an address managing it through its web GUI, Never block and the special ranges out; with Outside
addresses only, a LAN's IPv6 /64, a public DMZ, a delegated prefix, a static route's network, a tunnel's
and the private ones out, and in with it off; held addresses taken out when the settings or the firewall
change; the time kept from the last drop with the minutes set now, its end, the budget of a reading and
the cap; only the new addresses' states cut, nothing with Cut open connections off; one log line a
reading; the log read from where it stopped, a rotation's rest in `eve.json.0` first, a log emptied in
place and grown again from its start, a line cut in half; off, every address out and the table emptied;
on, nothing from before; taking one out at once, after the reading that saw it dropped again, and while
the minute's run holds the lock; the table put back after it lost its addresses; the minute's run taking a
drop logged while it runs, and waiting for the last one to end; nothing in while pf's connections, by which
it knows who manages the firewall, cannot be read; a configuration in the middle of a save waited for, not
taken for one with the feature off, and one that cannot be read at all changing nothing - what was read last
stands. `tools/test-ids.php` runs apply.php's
alias for it and each remover's own step taking it out - and switching it off where a rule names it - and
the test runs each remover's line emptying its table. What names an alias is looked for in the configuration
OPNsense holds, not in config.xml, which a save empties before it writes it; and `tools/test-removal.py` runs
each remover's lines about the tables of aliases gone, on a config.xml that is whole, being saved, or never whole.

On an XGS 3300, 2026-11-19, OPNsense 26.7.9 with os-xgs-npu, the files of [#18](https://github.com/AbdelmonemAwad/os-blocklists/pull/18)'s branch over
release 1.0.3, the
Intrusion Detection (Suricata 8.0) turned on in IPS mode (netmap) on one interface for the test, with a
local rules file: one rule dropping an HTTP request on an established connection, one dropping a lone SYN;
a client on that interface's network (config.xml, the configuration backups and the Intrusion Detection's
settings kept first and put back after - config.xml as before, the backups as many, Suricata stopped as it
was found, the rules file gone, no table of the list left):

- What Suricata writes: the HTTP drop - `"action":"blocked"`, `app_proto` `http`, `flow` 3 packets to
  the server and 1 back; the lone SYN - `"action":"blocked"`, no `app_proto`, 3 packets to the server
  (its retries) and none back. So both of what the plugin asks are needed: the SYN alone passes the
  first count.
- Outside addresses only on: the SYN's source refused 3 times ("a connection not seen established: no
  application protocol recognised"), the HTTP drop's source refused as inside the firewall's networks.
- Outside addresses only off: the source in `blocklists_ids` 2 to 3 seconds after its drop, its 7 pf
  states cut to none and its connection dropped on the coprocessor (cut.py: "1 connection dropped in
  hardware"); blocked both ways meanwhile; out of the table when its 5 minutes were over, and answered
  again at once.
- Taken out by the grid's button (a click on the page) and by its configd action: out at once.
- Never block: an address held left within 3 seconds of being written there, and a new drop of it was
  refused ("in Never block"). An address holding a connection to the firewall's SSH port: refused ("...
  or an address managing it").
- Turned off: the table emptied and the alias and its rules gone at once.
- The tab, in Arabic and English. Found there and changed in that branch: the tab's line said "0
  addresses held" above a grid holding one - it was the record of a run's end, written once a minute; it
  counts the state as it is now. The grid's remove button never showed - its column was named
  `commands`, which OPNsense's grid keeps for its own buttons; the dates and the drop count were cut by
  their columns.

Not tried on a firewall: a removal of the plugin with a rule of the owner's naming `blocklists_ids`
(the checks run each remover's own lines for it), Divert mode, an IPv6 source, and the reader's cost on a
busy log.

| IPS drops (Arabic) | Settings (Arabic) |
| --- | --- |
| ![The IPS drops tab, in Arabic](docs/images/ips-drops/ips-drops-ar.png) | ![The IPS drops settings, in Arabic](docs/images/ips-drops/ips-settings-ar.png) |

In English: [IPS drops](docs/images/ips-drops/ips-drops-en.png),
[Settings](docs/images/ips-drops/ips-settings-en.png).

The web policies by user (2026-11-19) are tested by the checks, and since 2026-11-20 on an XGS 3300, an
XGS 136 and a plain OPNsense in a virtual machine, with User Identity's own collector and
Suricata (below). `tools/test-policies.py` writes User Identity's `map.json` and `groups.json` as its
engine writes them, a config.xml with its rows and the policies, and Suricata's TLS lines, and stands in for OPNsense's `blocklists.py` and Unbound module (the
categories test's, with a matcher that knows the client's address, as Unbound's `policy_match()` does),
UT1's server, pf, `ifconfig`, os-xgs-npu's hwdrop and the system log. First two users on
two devices, the first blocked from a category by DNS and by server name - a name of it and a name under it,
on its IPv4 and its IPv6 address - the second let through. Then: a group row's users and a user row's held,
the user row's still where User Identity's groups cannot be read; an address marked shared, a mapping past
its expiry, the firewall's own address, one it depends on - a gateway, a dynamic gateway, a DNS server, a
forwarding server of Unbound, a VPN peer of any address taken as none - a row switched off in User
Identity, a policy switched off, the switch, Block Lists or User Identity off, User Identity not installed,
its map unreadable or of another form - no one held, and said; Unbound given a policy for each archive and
family, decided first for the users' addresses and for no other client, ahead of the policy for every
client and of an owner's policy for the network - whose allowlist does not let a policy's name through for
its user, but for an exact entry of its own lets that name through for the user too - the exceptions
anchored for the users too, a name once a policy though its file has it twice, 2,048 addresses a policy at
most and the rest counted for the tab; a held user's question passed on by its domain controller not held,
and the tab's warning where Unbound forwards nothing to User Identity's domain controllers, for each way
it may; host bits, two addresses, an address with no length or written long, the other family, Adult -
left out before OPNsense's parser would stop on them; every policy stamped, a rebuild that wrote nothing
owed and done at the next run; `categories.py` fetching a policy's categories, rebuilding only when the
addresses change, leaving out the archive of a category for every client, and taking all of it out when
the policies or Block Lists are off; `sni_cut.py` cutting both halves of a connection translated by NAT,
dropping in hardware once and before the kills, refusing a line older than the mapping, an end of the
firewall's and a name an exception covers, cutting a user with the web GUI open like any other and never
the web GUI's own connection, naming the user in the system log only with User Identity's Log user names
on, beginning at the log's end, reading a rotated log's rest, keeping to its budget, passing over the log
where no one is held, cutting nothing where the firewall's addresses cannot be read or the TLS log lacks
the server name, going on by the settings read last where `config.xml` cannot be read, saying from the settings - each way an interface leads to a gateway, outbound NAT off or
hybrid - and from twenty IPv4 lines of the firewall's own address that the users are seen after NAT, IPv6
cut all the same; and the removers rebuilding Unbound while a policy of the users is there.
`tools/test-policies.php` runs the groups and users field with a configuration tree of its own (the
switched-off mark, a row gone kept and marked), the model, its migration, the policy endpoints and the
grid's counts, the texts translated - the DNS part's warning too - and Apply's order; `tools/test-page.py`
runs the page's script under node with a stand-in for jQuery: the tab's lines on, off, without User
Identity and with each reason said, the DNS part's warning, the addresses over the cap, the grid's
endpoints and formatters, the Web categories tab's mark and the Lookup tab's lines; and reads what the tab,
the switch's help and the page's privilege tell the owner. Since 2026-11-22 it also drives the empty lines of
the web policies, the IPS drops (the setting off first, as the status says) and the fingerprints seen
through each grid's own load, reads that every long explanation is help, hidden until full help is on,
on a tab with a switch at the end of its line, and, since 2026-12-25, reads what the IPS drops and Web
categories tabs say while the self-check holds their part off (48 checks). Each part was broken in a copy of
the tree and a test failed for each (36 mutations at the build, 18 more at the review's fixes).

Run on the firewalls below, but for what "Not tried on a firewall" lists after them: User Identity's own
map from a domain controller's logons, the two users on two devices - by DNS, each device asking with
its own resolver (`nslookup` with no server, and the browser), which resolver answered recorded: the
domain controllers first, as a domain has it, then the firewall with the domain forwarded to them - and
by server name, a browser on each, with the Intrusion Detection on the users' interface and logging the
server name, and once on WAN alone, its default - Unbound's memory with a large category for users on
IPv4 and on IPv6, a listed name's query time with the lab's users held, the time from a logon to the DNS
block, the cut in hardware on the coprocessor, the page and its dialog in both languages, and a removal
with policies applied.

On the second XGS 3300, OPNsense 26.7.9 with os-xgs-npu and User Identity (os-useridentity) installed, on
2026-11-20 (06:21-08:52 UTC, the branch of [#20](https://github.com/AbdelmonemAwad/os-blocklists/pull/20) before its review's last changes) and on
2026-11-22 (07:29-08:15 UTC, with that day's change to `sni_cut.py`, below): the lab's Active Directory domain controller sending its logons to User Identity by NXLog
CE, as User Identity's page gives it; u1, in the group G-Staff, logged on at a client of the domain, and u2,
in no group a policy names, at the bench machine; one policy, "Staff: no gambling", for G-Staff with
Gambling; the Intrusion Detection in IDS mode on the users' interface, its TLS log keeping the server name
(config.xml, the configuration backups, Unbound's `dnsbl.json` and the plugin's folder kept first and put
back after, each time as kept):

- **The install.** Over release 1.0.3 and over 1.0.4, by `install/install.sh`: rc 0 in 4 s, the model from
  1.0.0 to 1.1.0 with the switch written off, the tab off, no `sni` folder made, no package added (205
  before and after).
- **By DNS.** Gambling fetched for the policy alone, 95,180 names, and marked so on the Web categories
  tab. u1 in User Identity's map 5 to 6 s after the logon; the client's /32 in the policy's `source_nets`
  in `dnsbl.json` 87 s (2026-11-20) and 112 s (2026-11-22) after it; the client's first 0.0.0.0 298 s
  after it (2026-11-22). u2 got the real address. The tab: Held now 1; the grid: Addresses now 1.
- **DNS as a domain has it.** The client asking its domain controller: the name resolved for real, and the
  tab showed the domain controllers' warning under By DNS. With the domain's zones forwarded to the domain
  controller (Unbound's Query Forwarding) and the client asking the firewall: 0.0.0.0, `nltest` still
  found the domain controller, and the warning went.
- **By server name.** u1's TLS connection to the Gambling name was cut, its last byte 7.1 s (2026-11-20)
  and 6.0 s (2026-11-22) after its start, dropped in hardware first; the `blocklists-sni` line named the
  policy, the address and the name, and no user (User Identity's Log user names off). The web GUI's own
  connection from that client was still in pf 12 s in and answered after the cut. u2's connection ran its
  20 s with nothing cut.
- **The Intrusion Detection on WAN.** On WAN alone: the tab's NAT warning, Suricata saw the connection from
  the firewall's own address, nothing cut. On WAN and an interface that leads to no gateway: the settings
  said nothing, 20 or more IPv4 TLS lines came from the firewall's own address and none from a client's,
  and the cut's line said the users are seen after NAT. Back on the users' interface: no warning, and the
  cut worked again.
- **The TLS log.** Extended logging instead of the server name alone: no warning, still cut. Custom logging
  without the server name: the TLS log's warning, nothing cut.
- **A shared address.** u3 logged on at u1's address: marked shared, held by no policy, nothing cut, and out
  of Unbound's policy at the next run (138 s after the logon, 2026-11-22); after Forget, u1 back in
  `dnsbl.json` at the run after.
- **What the firewall depends on.** The client's address put among System: Settings: General's DNS
  servers: Held now 1, then 0, the grid 0; taken out again, held again.
- **The cost.** 20 queries from the client to the firewall, the Gambling name answered 0.0.0.0: median
  2.7 ms (2026-11-20) and 1.9 ms (2026-11-22, mean 3.4); `www.example.com`: median 2.5 and 1.9 ms.
  Unbound's memory: 72,680 KiB before the users' policy and 150,436 just after (2026-11-20), 72,764 and
  163,416 (2026-11-22). A rebuild of Unbound's blocklist at the plugin's pace, a 9 MiB blocklist: 1.0 to
  1.6 s, 0.99 to 1.54 s of processor time, 108,320 to 143,220 KiB at its peak (2026-11-20, four
  rebuilds); 1.2 and 1.4 s, 1.11 and 1.27 s, 111,024 and 122,360 KiB (2026-11-22). `configctl unbound
  dnsbl` waited 1.21 to 1.24 s, and 1.23 s.
- **The page's data.** Read through its configd actions and the installed page: the dialog offers
  G-Sales, G-Staff, u1, u2, and u3 marked "switched off in User Identity"; the tab's Held now and By DNS
  (95,180 entries, about 74 MiB estimated) and its cuts by server name; the grid's Addresses now and Cut
  by name; the Web categories tab's mark; Lookup naming "the web policies by user" once, never their
  networks.
- **The removal.** `install/uninstall.sh` with the policy applied: rc 0 in 3 s, no policy of the plugin
  left in `dnsbl.json`, `/var/db/os-blocklists` gone, nothing of the plugin left, nothing of User
  Identity's changed (its paths, its collector's process, its tables and its settings).

On the same XGS 3300 on 2026-11-29, in three passes (10:59-11:23, 12:38-12:55 and 22:48-23:05 UTC; the
figures are the last two's), at that branch's last commit, its code as on 2026-11-22: the domain
controller did not answer, so the bench machine stood in for it, sending logon events with no directory
behind them. The lab's install of 2026-11-22 was removed by its own `uninstall.sh` (rc 0 in 3 s, nothing left), then the branch installed as an owner installs it: rc 0
in 4 to 5 s, the model at 1.1.0 with the switch off; over release 1.0.4 with its settings saved: rc 0 in
4 s, the settings migrated to 1.1.0 and the switch written off. u1 mapped 3 s after the logon event; the
client's /32 in `dnsbl.json` 144 and 142 s after it, by the run every five minutes; the client's first
0.0.0.0 285 and 284 s after it; Unbound's memory up by 80,344 and 80,212 KiB, `dnsbl.json` by 9,946,804
bytes. u1's TLS connection cut 7.1 and 6.1 s after its start, "1 connection dropped in hardware" logged
before the cut, no user named, only the server name in the TLS log; the web GUI's connection kept; the
bench machine, mapped to no one, streamed 20 s uncut. The tab then read "1 connections cut now, 1 in all;
1 dropped in hardware now". The removal with the policy applied: rc 0 in 3 to 4 s, as on 2026-11-22.

On the XGS 136, OPNsense 26.7.9 with os-xgs-npu:

- **2026-11-20 (08:53-15:33 and 19:40-19:57 UTC)**, with a route on the test PC that sent the lab domain's
  traffic through the XGS 136 for the evening's run: the install (the same migration and switch, and the
  tab's warning that User Identity is not installed, before it was), User Identity with NXLog CE from the
  domain controller, a TCP connection from the domain's client through the XGS 3300 and the XGS 136 to a
  listener behind it, u1 mapped 4 to 5 s after the logon and in `dnsbl.json` 130 to 298 s after it, the
  NAT warning, the page's data, the removal. The cut by server name did not cut: Suricata logged the name
  from u1's address, and nothing read it. Found on 2026-11-22 and changed in that branch the same day: with
  the web policies on and the Intrusion Detection off, the minute's run of `sni_cut.py` ended at its
  first reading, and once the Intrusion Detection was turned on nothing read its log until the next
  minute, which begins at the log's end; the run now goes on watching the settings through its minute.
- **2026-11-22 (about 02:44-03:12 UTC)**, without that route: the domain controller and the users' devices
  stood in for by jails on the LAN's bridge, the domain controller's sending logon events as NXLog CE
  does. u1 and u2 mapped within 5 s; Gambling fetched in 5 s; the device's /32 in `dnsbl.json` 155 s
  after the logon. u1's device got 0.0.0.0 for a name not asked before, u2's the real addresses, not from
  Unbound's cache (229 and 666 ms). The fault above reproduced - the Intrusion Detection turned on in the
  middle of a minute, u1's connection ran 39.8 s uncut - and with that change the same sequence was cut 1 s
  after its start; through WAN to the name's real host, u1's connection was cut at 1 s and u2 got 6
  answers of 6. Extended logging: cut at 2.3 s; the TLS log with JA4 alone: the warning, nothing cut. A
  shared address: held by no one within 4 s, a 39.8 s connection uncut, out of `dnsbl.json` 23 s later.
  What the firewall depends on, Lookup and the removal (rc 0 in 3 s) as on the XGS 3300.
- **2026-11-29 (12:40-12:58 UTC)**, at that branch's last commit, with the same stand-ins: the lab's
  install of 2026-11-22 removed by its own `uninstall.sh` (rc 0 in 3 s), the branch installed as an owner
  installs it (rc 0 in 4 s, no package added, config.xml not saved). u1 and u2 mapped 3 s after their
  logon events; Gambling kept in 5 s; the device's /32 in `dnsbl.json` 7 s after the policy's save,
  loaded by Unbound 2 s later; u1's device got 0.0.0.0, u2's real answers; Unbound's memory from 52,136
  to 132,132 KiB (+79,996), `dnsbl.json` up by 9,946,807 bytes. The Intrusion Detection on WAN and an
  interface with no gateway: no warning in the settings, 22 TLS handshakes of 22 through WAN logged from
  the WAN address, the tab's line that the users are seen after NAT, u1's connection through WAN not cut.
- **Users on IPv6, 2026-11-29.** u1's device given a second, IPv6 address, and a logon event from it:
  mapped 2 s after it, Held now 2; the policy for IPv6 in `dnsbl.json` with the /128 116 s after it, the
  file from 9 to 17 MiB (+7,900,274 bytes), loaded by Unbound 45 s later. The device asking over IPv6:
  0.0.0.0 for A, no address for AAAA. Unbound's memory from 132,132 to 214,756 KiB (+82,624; +162,620
  against no policy); the tab's estimate 74 MiB a family, 149 MiB for both (190,360 entries). A rebuild:
  `configctl unbound dnsbl` 1.54 s; by hand 2.71 s, 1.49 s of processor time, 202,052 KiB at its peak.

On a plain OPNsense 26.7.7 in a virtual machine, 2026-11-20 (08:55-09:32 UTC), with nothing of os-xgs-npu
and a stand-in domain controller: the install over 1.0.3 (the migration, the switch off, the tab's warning
that User Identity is not installed), the policy (the /32 in `dnsbl.json` 108 s after the logon), the
domain controllers' warning and its going with Query Forwarding, the cut by server name (2.0 s after the
connection's start, its `blocklists-sni` line, the web GUI's connection kept, u2 uncut), extended logging
and the TLS log's warning, a shared address, what the firewall depends on, and the removal - each passing
once the lab's own script was right.

Not tried on a firewall:

- the domain's own client through the XGS 3300 and the XGS 136 since the change of 2026-11-22, and the query times and
  rebuild figures with the domain's DNS through the XGS 136: they need the route on the test PC that sends
  the lab domain's traffic through the XGS 136, which the runs after 2026-11-20 did not have;
- the cut dropped in hardware on the XGS 136: the stand-ins' traffic never crosses the coprocessor (0
  flows in 14 readings over 27 s on 2026-11-29, and "0 connections dropped in hardware"); it was shown on
  the XGS 3300;
- users on IPv6 with a domain's own logons: the lab's test domain has no IPv6; the XGS 136's stand-in
  took their place;
- the page and its dialog looked at in a browser, in both languages and both themes: their text and data
  were read from the installed page and its actions; and a browser on each device - the devices asked
  with a resolver's query and a TLS client;
- a removal by the package (`pkg delete`) with policies applied: `install/uninstall.sh` only;
- the plain OPNsense since the change of 2026-11-22: it ran on 2026-11-20 only.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-blocklists`.

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP and the rules hook with `php -l` and the Python with `py_compile` before anything is
copied (since 2026-10-29: checked after the copy, a hook with an error stayed where every filter reload
includes it), then copies `src/` onto `/usr/local` (the rules hook and the cron entry for the cuts with
it), puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Firewall without), writes the fetch
frequency into the plugin's aliases already there (`fetch-frequency.php`, above) and records the commit
for the self-update. Safe to run again: the settings in config.xml are kept, and where the disk has no
room for the new files, the ones before stay as they were. Nothing is blocked until
lists are chosen on the page and applied. `sh install/uninstall.sh` removes the plugin and its rules; the
`blocklists_*` aliases stay in Firewall: Aliases, blocking nothing, and OPNsense goes on fetching their
lists as often as they last said. Where the filter reload it does last does not load, the rules stay in pf
until one does: it says how many, and exits 1.

**Before removing it**, turn **Enabled** off and **Apply** to take the aliases away as well: the
Apply removes each alias of the plugin's that nothing else names (one that a rule of the owner's
names is switched off instead). The removal itself, by the script or by pkg, stops a cut that is
running, deletes what the cuts kept in `/var/db/os-blocklists`, and empties the pf table of each of
the plugin's aliases that is gone - a table outlives its alias, and went on
holding the addresses (all of this since 2026-10-29). Since 2026-11-19 it also removes the web
categories' handler from OPNsense's folder of Unbound blocklist handlers - by its own name, never the
folder - with what Python compiled of it there, deletes the categories fetched, and rebuilds Unbound's
blocklist (`configctl unbound dnsbl`) while it still holds the plugin's policy, so nothing of the
plugin's stays in Unbound. An install or an update rebuilds it only where categories are applied and
`dnsbl.json` was not written by the handler just installed (its stamp holds the handler's source); where
a run of the script is going on, or the rebuild is not done, it is owed to the next run, within five
minutes. And it takes the IPS drops' alias, `blocklists_ids`, out of config.xml (switched off instead
where a rule of the owner's names it), through OPNsense's own alias model, before its filter reload, and
empties its table after it whatever names the alias - its addresses are the plugin's, held for a while - so
no alias, rule, table or state of it stays. Since 2026-11-19 the rebuild looks for every policy of the
plugin's by the first four parts of their ids, `f188da6c-137b-41dd-b504-`, so those of the web policies by
user leave Unbound too; the cut by server name stops with the other scripts, and its record goes with
`/var/db/os-blocklists`. Nothing of User Identity's is touched.

**From a release's package.** A release carries `os-blocklists-<version>.pkg` and `SHA256SUMS`, built by
`tools/make-package.sh` in the release workflow; it was added with pkg on a plain OPNsense on
2026-10-29 - see [What is tested](#what-is-tested). Check it and read it before adding it, as root:

```sh
sha256sum -c SHA256SUMS
pkg info -lF os-blocklists-*.pkg       # every file it will write
pkg add os-blocklists-*.pkg
```

`pkg delete os-blocklists` takes the rules hook with the files and reloads the filter, so the rules
leave pf - where that reload does not load, it says how many stay in pf until one does; the settings and the `blocklists_*` aliases stay, blocking nothing (see **Before removing
it**, above). The same package is built on the firewall from a checkout with
`sh tools/make-package.sh -o /tmp`.

## Updates

Taken by hand, to this repository's **releases**: from **XGS: Updates**, its *Plugins* tab, where an
[os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) that lists this plugin is installed - the
tab calls `/usr/local/opnsense/scripts/blocklists/self-update.py`, with `check` to ask and without
it to install - or by running that script. The plugin's cron entry runs the cuts every minute, never
the self-update; no cron entry runs that. It reads the latest release's signed manifest and, when the release is
ahead of what is installed, downloads the archive the manifest names and runs the `install/install.sh` it carries - the same
script a hand install runs. A change merged on `main` reaches an installed firewall when it is
released, not before.

- **Signed releases** (since 2026-11-07). A release is installed only as signed with the project's release key. It carries
  `os-blocklists-<tag>.tar.gz`, the tag's tree made by `git archive`; `release.json`, the manifest - the tag, its
  commit and date, the archive's SHA-256 and size; and `release.json.sig`, the manifest's Ed25519 signature, made by
  the project's private signing repository, never by this repository's CI. The public keys are installed in
  `/usr/local/opnsense/scripts/blocklists/release-keys/`. A release whose signature does not verify with one of them,
  or whose archive is not the one signed, is not installed, and a release not signed is not offered. GitHub's API
  and npuforge.org's copy of it no longer choose what is installed, and the tag's commit is confirmed with GitHub
  before the download. A release is made a draft by `release.yml` and published only once it is signed.
- **Only forward.** What is installed is recorded in `/usr/local/share/os-blocklists/installed.json`
  by the installer: the commit, from a git checkout or from the `.source-commit` stamp an update
  leaves in the tree. A firewall running something newer than the release - by the date signed - is not taken back; an
  install with no commit recorded takes the latest release once.
- **A package install records no commit**, so its first self-update takes the latest release and
  installs it with `install/install.sh`, outside pkg. A package is updated with a newer package
  instead: `pkg add -f`.
- **What happened** is in the system log as `self-update`, in
  `/usr/local/share/os-blocklists/update.json`, and the installer's output in `update.log` beside it.
- `self-update.py check` says what it would do and changes nothing.

Tested by `tools/test-self-update.py`, which the checks run - releases made and signed in the test with
throwaway keys: what is taken and refused, and what an update installs - and on an XGS 3300 through the
*Plugins* tab, with seven other plugins: [the plugins' signed releases, measured](https://github.com/AbdelmonemAwad/os-xgs-npu/blob/main/docs/measurements/signed-plugin-releases-2026-11-07.md).
How a release is laid down is tested by `tools/test-copy-files.py`: each file whole, by a rename, and none of
them where the disk has no room for all; and what the package's removal takes of a release installed over it.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Block Lists looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl blocklists selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `blocklists`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Web categories | The Unbound handler is no handler OPNsense takes and nothing is fetched; Unbound's blocklist is rebuilt without the categories' policy, the owner's own lists as before. The web policies' cut by server name goes on, with the names fetched before. | OPNsense's own Unbound blocklist update run over the plugin's handler, as an update would merge it. |
| IPS drops | Nothing the IPS drops is entered, and blocklists_ids is emptied. The IPS itself goes on as OPNsense runs it. | OPNsense's IDS settings (its IPS modes), where OPNsense has Suricata write its log, the blocked alerts in that log read as the blocker reads them, and the firewall's own addresses (ifconfig) and pf's states read as its guard reads them. |
| Block rules | The rules hook registers no rule and the filter is reloaded: what the lists blocked passes. The lists' aliases stay, and block nothing; this plugin cuts no connection for them, and what the coprocessor had dropped for them by its cut goes back to the host within a minute. A list chosen in XGS: Settings is os-xgs-npu's to cut, and goes on being cut. | The block rules as OPNsense's own classes write them, the owner's lists and one list of the check's own (each a quick block that still matches its own table, a "from inside" rule on the inside interfaces), and the firewall classes and functions the rules hook calls. |

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-blocklists/selfcheck.json`. It cannot see what no file and no command shows - how OPNsense
behaves with real traffic - which os-xgs-npu's behaviour tests look at on a lab appliance before a release
reaches anyone.

<!-- selfcheck: end -->

### Block Lists' own checks

The self-check above is os-xgs-npu's kit, the one the other plugins' self-checks are written from.
Release 1.0.6 had a self-check of its own, and its checks are all kept: each is now one of the kit's or
one of the plugin's own in `selfcheck.py`.

- *Block rules* - the classes and functions the rules hook calls (`contract.json`'s `Firewall\Plugin` and
  `Firewall\Alias`, `is_ipaddrv4()` and `is_ipaddrv6()`), and its rules rendered by OPNsense's own classes
  in a dry run: the owner's lists and one list of every kind of the check's own (`blocklists_selfcheck`,
  which the hook registers in that dry run only). Each must be a quick block that matches its own table, a
  "from inside" rule on the inside interfaces, and an "in" and an "out" line must be written, each ending in
  its description. A rule whose table OPNsense dropped would block everything; one whose interface it
  dropped would be a rule of every interface. An error the hook catches on the owner's lists fails it too,
  and so do OPNsense's aliases no longer read, whether Block Lists is on or off;
  should one of OPNsense's calls in the hook fail before a check has run, the error is logged under
  `blocklists` and the filter reload goes on without the plugin's rules.
  Switched off, nothing blocks a listed address, so "Cut open connections" cuts nothing for one either: what
  the coprocessor had dropped for the lists is handed back to the host by `cut.py`'s next run, within a
  minute, and the first run after the rules are back cuts what the lists name. A list chosen in XGS: Settings
  is os-xgs-npu's to cut ([Beside os-xgs-npu](#beside-os-xgs-npu)), which knows nothing of this self-check and
  goes on cutting it. The Lists tab says that the rules are switched off, and so does the IPS drops tab while
  what the IPS drops is blocked.
- *IPS drops* - OPNsense's IDS settings (its IPS modes), where OPNsense has Suricata write its log, the
  blocked alerts in that log read as the blocker reads them, and the firewall's own addresses (`ifconfig`)
  and pf's states read as its guard reads them - what keeps the firewall and whoever manages it from ever
  being blocked. The IPS drops tab says when it is switched off.
- *Web categories* - OPNsense's own Unbound blocklist update run over the plugin's handler
  (`selfcheck_unbound.py`), as the update would merge it. Switched off, the handler is no handler OPNsense
  takes, so a change in how OPNsense calls its handlers stops nothing of the owner's. The card, the Web
  categories tab and the Web policies tab's By DNS say so. Nothing is fetched meanwhile; what is chosen, and
  the addresses of the web policies' users, are still written down every five minutes and at Apply, so what
  Unbound is given when they are switched on again is what is chosen then, not what was chosen before.
- and, switching nothing off: OPNsense's files and programs the plugin calls and its own files,
  `feeds.json` read as JSON, pf on, configd and cron, Unbound and Suricata where they are used, a pf table
  for each list, Unbound holding the categories' policy, and the plugin's model.

A part whose feature is not turned on (the IPS drops' blocking off, no web category chosen) is switched
off all the same where its check fails, but is a warning in the log and is left out of OPNsense's status.
After an update of OPNsense the first look comes once its packages are in, before the base, the kernel and the
reboot, so the boot's first filter load already reads what that look switched off; the whole look comes once
the firmware run is over.
The hooks are `rc.syshook.d/start/50-blocklists-selfcheck` and `rc.syshook.d/update/50-blocklists-selfcheck`,
the hourly look `cron.d/blocklists-selfcheck`; an install takes away the hooks of 1.0.6, the one release
that had them (`50-blocklists`). Where `/var` is in memory the record is gone after a reboot, so the first filter load of
that boot registers the rules until the boot's check finds the parts again.

Tested by `tools/test-selfcheck-core.py` (the kit's part, held to this plugin) and `tools/test-selfcheck.py`,
which the checks run, with stand-ins for OPNsense, pf, ifconfig and Suricata's log: the rules hook's dry run
through the kit's probe and a stand-in of OPNsense's firewall classes, the rules as opnsense/core 26.7's
own Firewall classes write them (`tools/fixtures/selfcheck-rules-26.7.json`), and what could not be looked at -
no memory, a program ended by a signal, not in time or not started for want of a library - switching nothing.
Before the kit, by hand, the
dry run against OPNsense core 26.7.10's own Firewall classes and `selfcheck_unbound.py` against its own
Unbound blocklist package both passed as they are, and both failed once the core's code was changed the way
each guards against; with the web categories switched off, that package's own handler registration took only
the owner's lists. On an appliance, before the kit and before release 1.0.6: installed from its pull request
([#23](https://github.com/AbdelmonemAwad/os-blocklists/pull/23)) on an XGS 3300 with OPNsense 26.7.10, as an
owner installs it, each part's assumption broken on purpose switched off only that part, with no ping lost
through the firewall and OPNsense's status naming it, and the next passing check switched it on again; a
reboot with the rules off kept them off. On the kit, on 2026-12-26, on an XGS 3300 and an XGS 136 with OPNsense
26.7.11, everything of the plugin in use: installed over 1.0.6 by its own `install.sh`; OPNsense's files changed
by hand the way an update could change them, which switched off each of the three parts for its own reason, and
the next hourly look switched them on again once the files were back; the libraries Python and PHP read XML with
taken away one after another, which switched nothing off; a restart, after which every check passed. Removed by
its own `uninstall.sh` and installed again on the XGS 3300. Not tried: `/var` in memory, and an update of another
package alone, which runs no hook (the next hourly look, boot or update looks).

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates** (listed there since os-xgs-npu 0.1.0-alpha.8, and installed with the project's update since 0.1.0-alpha.8.2), its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue.

Every XGS image carries it: [xgs-image-builder](https://github.com/AbdelmonemAwad/xgs-image-builder)
takes it from this repository at the ref its `components.list` names (since 2026-10-25) and installs it
at the image's first boot, where it is on with no list chosen and blocks nothing until lists are chosen
in its Settings.

## Licence

BSD 2-Clause - see [LICENSE](LICENSE). The lists are their publishers', under their own terms, linked
from the page; the plugin fetches them and redistributes none. The web categories are UT1's
(Université Toulouse 1 Capitole), under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/),
fetched by each firewall from UT1 itself; `categories.json` holds their names and sizes, and labels and
descriptions in this project's own words, not UT1's lists.
