# CLAUDE.md — NetEmu

Briefing for Claude Code. Read this first when opening the repository on a new machine.

## What this is
NetEmu is an educational network simulator in the spirit of Cisco Packet Tracer.
- Stack: Python 3.11+ with PySide6 (Qt Widgets).
- Devices from several vendors are configured through their *native* CLI dialects:
  - routers and switches: Cisco IOS, MikroTik RouterOS v7, Juniper Junos, Huawei VRP, Extreme EXOS;
  - end hosts: Windows cmd and an Ubuntu-style Linux shell.

There is a canvas with cables, a simulation mode with packet animation, labs with automatic checks,
teacher mode, LAN collaboration and a Russian/English UI.

Current version: **0.24.0** (`netemu/__init__.py`, `pyproject.toml`, `installer/netemu.iss`).
- README.md is in English, README.ru.md in Russian.
- User docs are in `docs/en` and `docs/ru`; they are also shown in the app via F1.

## Working with the owner
- **Language.**
  - Reply in **Russian**; the owner writes in Russian.
  - Write commit messages, the README and screenshots in **English**. Screenshots must show the English UI.
- **How they work.** The owner often says "Что еще?" ("what else?"), then hands over the whole list to do
  autonomously ("Начинай … и до конца" — start and go to the end). Work through it fully without asking
  more questions, then give a concise Russian report: what was done, what was verified, what is still open.
- **Rules.**
  - Do not install software without asking. Inno Setup 6 and GitHub CLI were already approved and installed.
  - Commit and push only when asked.
  - Never kill all python processes; stop only what you started.
  - Never commit secrets, real passwords, tokens or personal data. This includes local paths with the
    Windows user name and the owner's real email.
    - Before every commit, scan the staged files (`git grep` for tokens, keys, user paths and emails).
    - Passwords in the docs, examples and labs (`netemu123`, `cisco`, `Cisco123`, `S3cret!`, `mt123`, …)
      are deliberately fictional training values. Keep new examples fictional too.
  - Commits are authored as `Gadzhik <28716956+Gadzhik@users.noreply.github.com>`. Never put a real email
    into commits or anything sent to outside services.
- **GitHub.** Account `Gadzhik`, private repository `netemu`.
  - Git Credential Manager holds the HTTPS login, so `git push` works.
  - For the API (creating repos, running workflows) use the GitHub CLI after `gh auth login`.
  - On Windows the CLI is at `C:\Program Files\GitHub CLI\gh.exe`.

## Setup on a new machine
```bash
python -m venv .venv
.venv/Scripts/pip install -e .[dev] pytest-qt pyflakes      # Linux/macOS: .venv/bin/pip
.venv/Scripts/python -m netemu                                # run the app
.venv/Scripts/python -m netemu examples/multivendor-demo.netemu
```

## Everyday commands (all must stay green before finishing a task)
```bash
.venv/Scripts/python -m pyflakes netemu tools         # lint, must print nothing
.venv/Scripts/python -m pytest -q tests                # ~500 tests, ~10-20 s, GUI tests off screen
.venv/Scripts/python tools/gen_docs.py                 # regenerate CLI command tables in docs/*/*.md
.venv/Scripts/python tools/make_labs.py                # rebuild + verify the 42 ready-made labs (…: labs_more/ddos/malware.py, 31-33: labs_l2.py, 36-38: labs_automation.py, 39: labs_multicast.py, 40-42: labs_sdwan.py)
.venv/Scripts/python tools/screenshots.py              # re-render docs/images/*.png (English UI, off screen)
.venv/Scripts/python tools/build.py                    # PyInstaller build -> release/ (zip; setup.exe via Inno Setup)
```
- `tests/test_docs.py` fails when:
  - the generated command tables are stale (run `gen_docs.py`);
  - a fenced example in the vendor docs produces a CLI error (every code block in the
    hand-written part of `docs/*/<vendor>.md` is executed);
  - a GUI string has no English translation in `netemu/i18n.py` (the `EN` dict, keyed by the Russian text).
    The UI languages are Russian and English only (the owner does not want others).
- `tests/test_gui.py::test_english_interface_has_no_russian_text` scans the menus in English mode.

## Architecture
- `netemu/core/` is the simulation core and has **no Qt imports** (keep it that way).
  - `engine.py`: discrete-event engine.
    - Virtual time in ms; `schedule`, `run`, `run_until`.
    - Pub/sub events through `emit` and `subscribe`: device_added, device_changed, link_added,
      device_moved, console, frame_delivered, …
  - `devices/`: the device classes.
    - `Router`. `Switch(Router)` is an L3 switch; `AccessPoint(Switch)`.
    - `Host`, `Server`, Linux variants, `IPPhone(Host)` in `phone.py`, `Internet` cloud.
    - The model catalogue (`MODELS`, `create_device`) is in `devices/__init__.py`.
  - `stack/`: ARP, IPv4/ICMP, IPv6/ICMPv6/NDP, ping and traceroute jobs.
  - `routing/`: OSPF, `ospf6.py` (real LSDB, areas), `v6igp.py` (RIPng), RIP, BGP, `fhrp.py` (HSRP/VRRP).
  - `services/`: dhcp, dhcp6, dns, http, `remote.py` (Telnet/SSH), `mgmt.py` (Syslog/SNMP/NTP).
  - `security/`: acl, nat, `nat64.py`, `qos.py`.
  - `tunnel.py`: GRE/IPsec via `TunnelPort`.
  - `lab.py`: labs, checks, teacher-mode encryption, `plant_fault`, HTML report.
  - `collab.py`: snapshot/diff/apply sync used by LAN collaboration.
  - `persistence.py`: the `.netemu` JSON format.
    - Device configuration is a vendor-neutral dict: `Device.to_config()` / `apply_config()`.
    - Every new feature must round-trip through it.
- `netemu/core/cli/`: vendor dialects (`cisco.py`, `huawei.py`, `juniper.py`, `mikrotik.py`, `extreme.py`,
  `windows.py`/`host.py`, `linux.py`).
  - Built on the declarative command-tree parser in `parser.py`: `P.kw` / `P.arg`, `negatable`, handlers
    `lambda s, a, n:`.
  - Trees are post-processed in `build_trees()`. When adding a keyword that already exists in a mode,
    **merge into the existing node** (duplicates cause "% Ambiguous command").
  - Juniper edits a *candidate* config dict that is applied on `commit`.
  - MikroTik is menu-path based (`m[("ip","address")] = {cmd: (help, fn)}`).
  - Shared helpers live at the bottom of `cli/base.py`.
- `netemu/gui/`: PySide6.
  - `main_window.py`, `canvas.py` (scene reacts to engine events), `items.py`, `terminal.py`,
    `device_dialog.py`, `lab_panel.py`, `phone_panel.py`, `services_panel.py`, `theme.py`
    (light/dark + UI scale, colours read from `theme.COLORS` at paint time), `collab.py` (QtNetwork
    transport, PIN), `icons.py` (SVG icons rendered with QtSvg).
- `netemu/resources/labs/*.netemu`: generated by `tools/make_labs.py`.
  - English texts come from `tools/labs_en.py` (`Lab.translations["en"]`).
  - Never hand-edit the .netemu files; change the generator and rebuild.
- CI is `.github/workflows/build.yml`.
  - Job `test`: every push/PR, on Windows and Ubuntu with Python 3.11–3.15. **macOS was dropped from
    CI in 0.24.0** — GitHub's macOS arm64 runners kept failing to be acquired ("not acquired by Runner",
    pure capacity) and blocked the release; macOS still builds locally via `netemu.spec`/`build.py`.
  - Job `build`: tags `v*` or a manual run; builds the Windows zip + setup.exe and the Linux tar.gz. The
    Linux tarball is distro-neutral (`installer/linux/netemu.sh` installs Qt libs via apt/dnf/zypper/pacman,
    so it runs on Debian/Ubuntu, Fedora and Arch-based systems such as **Omarchy**; a clean-container
    dep-check covers ubuntu:24.04, fedora:41 and archlinux:latest, `continue-on-error` so a distro quirk
    can't hold back the release).

## Installation and dependencies
- **Windows**:
  - PyInstaller bundles the MSVC runtime DLLs and the UCRT.
  - `installer/netemu.iss` also checks the system-wide VC++ 2015–2022 runtime (registry
    `HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64`). When it is missing, setup tells the
    user, downloads it (`CreateDownloadPage`) and installs it.
  - Test that path with `setup.exe /FORCEVC=1`.
  - `MinVersion=10.0` (Qt 6).
- **Linux**:
  - `installer/linux/netemu.sh` is the launcher. It checks the X11/EGL libraries Qt needs and installs the
    missing ones with apt, dnf, zypper or pacman after asking (`NETEMU_ASSUME_YES` / `NETEMU_SKIP_DEPS`).
  - `installer/linux/install.sh` installs for the current user (menu entry, `.netemu` MIME type).
  - `tools/build.py` copies both into the tarball.
  - CI runs the dependency installer in clean `ubuntu:24.04` and `fedora:41` containers.
- **macOS**: `build.py` ad-hoc signs `NetEmu.app` (`codesign -s -`). It is not notarized, so the first start
  needs right-click → Open.
- Running ISCC from Git Bash mangles `/Q` and `/D…` switches; call it from PowerShell.

## Gotchas learned the hard way
- `engine.run(max_time=X)` is **relative** (X more virtual ms). `run(max_time=engine.now + X)` doubles the
  clock every call; "Apply the solution" froze the GUI for minutes that way. Use `run_until(...)` for absolute.
- `QAction.triggered(bool)` and `QPushButton.clicked(bool)` pass `checked` into slots with optional
  parameters (`class_join(address=False)`). `MainWindow._act` wraps non-checkable actions; for buttons connect
  a lambda.
- Cisco `enable` asks for the enable secret on the console too (as real IOS); `lab.apply_script` answers the
  prompt with the device's own secret. `plant_fault(..., lab=lab)` only keeps a fault that breaks a check.
- The router/switch Config form: rebuild only the table you changed (`_load_routes`), not `load()`, or unsaved
  edits are lost.
- FortiGate keeps its config in `extra["forti"]`; `FortiSession._sync()` pulls form/project changes in before
  `config`/`show`, otherwise the next CLI change overwrites them.
- DDoS floods are **one probe IPv4 packet per second** carrying `pkt.flood` (a `FloodTag`). `Link.transmit`
  calls `DdosMonitor.offer()` *before* capping to `capacity_bps` (else utilisation reads 1.0) and drops
  legitimate frames by overload. Every filter (ACL, NAT, uRPF, QoS police, cloud protection) must handle
  the probe as the whole flow. Traffic the cloud sends itself (reflectors) bypasses `egress_filter`, so
  `Internet.send_ip` applies the provider protection too.
- Worm exploits are real packets (TCP SYN carrying `ExploitPayload`) caught by `malware.on_packet` in
  `Host.deliver_protocol` and `Server.deliver_protocol`; malware log messages go through `tr()` (Russian keys).
- `Port.is_up` is hot (every packet): keep `Link.too_long` cheap (fast path when nothing is placed).
- Exercising the real GUI: drive `MainWindow` with QTest (menus via `QAction.trigger()`, shortcuts sent to
  the activated window's `view`), answer `QInputDialog`/`QFileDialog` by monkeypatching, record
  `sys.excepthook` (exceptions in Qt slots) and `qInstallMessageHandler`. Run it maximized on the real
  platform and look at the screenshots; this found most of the bugs fixed after 0.4.0.
- **Do not write Python through bash heredocs** on this Windows machine: `\n` escapes inside the code
  get mangled (unterminated strings). Write a script file with the Write tool and run it instead.
- Keep code **Python 3.11 compatible**:
  - no same-quote nesting inside f-strings;
  - no backslashes inside f-string expressions.
- Nested `P.kw` trees: count parentheses carefully, mismatches were frequent.
- The doc examples all run on **one** device in sequence, so later sections must not conflict with
  earlier ones (use unique VLAN names and addresses). A config-mode example must also leave the session in
  operational mode at the end (Junos: finish with `commit and-quit`), or the next block's operational
  commands fail with a syntax error.
- A router/switch **hostname change renames the device** (the canvas label follows the hostname via
  `topology._sync_name`), so a stale device-name lookup after an automation job/commit returns `None`;
  refill name combo boxes after applying config. Automation features are vendor-neutral: they work on the
  `to_config()` dict and `create_cli()`, so the core (`core/automation/`) never imports Qt or a dialect.
- Shortcut F5 is taken by simulation Play; lab check is F6.
- `MainWindow.shutdown()` is idempotent (guarded); the collaboration session is stopped there.
- Off-screen screenshots need fonts: `QT_QPA_FONTDIR=C:/Windows/Fonts` (`tools/screenshots.py` sets it).
- Wide widgets inside docks force the main window layout (the simulation filter row once made the dock
  about 1250 px wide); use grids or wrapping.
- `QSettings` stores the UI language, theme and scale. GUI tests restore light theme / 100 %.
- Keep app-wide Qt changes (`QApplication.setFont`, palette) out of `test_gui.py`: after the many windows
  its tests leave behind they crashed Windows + Python 3.11 in CI (heap corruption). The theme/scale test
  lives in `tests/test_appearance.py`. Close Qt sockets with `classroom.close_socket()` (block signals,
  abort, deleteLater), never a bare `disconnectFromHost()` on an object about to be dropped.

## History (what has been built, in order)
1. **MVP**: canvas, cables, Ethernet/ARP/IPv4/ICMP, static routing, Cisco CLI, save/load, simulation mode,
   PyInstaller build.
2. **Vendors and protocols**:
   - MikroTik, Juniper, Huawei, then Extreme; Windows and Linux host shells;
   - VLAN/trunk, STP, OSPF, BGP, RIP, ACL, NAT, DHCP, DNS, HTTP, IPv6;
   - L3 switching on every vendor; Telnet/SSH between devices; IPv6 traceroute.
3. **0.2.0**:
   - Internet cloud, EtherChannel, HSRP/VRRP, OSPFv3/RIPng/DHCPv6, port security/DHCP snooping, Wi-Fi;
   - labs with checks, undo, notes/frames, PNG/SVG export;
   - icon style "A" (SVG), app icon variant 1 "Topology", installer script.
4. **0.3.0**:
   - real OSPFv3 (LSA/areas, O/OI), NAT64, GRE/IPsec, QoS, Syslog/SNMP/NTP;
   - VoIP (IP phone with PC passthrough port, voice VLAN, CME, RTP), Cisco `interface range`;
   - 12 ready-made labs; teacher mode with encrypted solution, fault injection and reports;
   - dark theme and UI scale, LAN collaboration;
   - English README and screenshots; first git commit; CI test matrix.

5. **0.4.0**:
   - vendor gaps closed: QoS and voice VLAN on every vendor, IPsec on every router, NAT64 for TCP/UDP;
   - EIGRP (`routing/eigrp.py`), IS-IS (`isis.py`), MPLS/LDP (`mpls.py`), VRF-lite (`Port.vrf`, `Router.vrf_ctx`);
   - stateful firewall (`security/stateful.py`: Cisco ZBF, SRX zones), 802.1X + RADIUS, AAA/TACACS+
     (`services/aaa.py`); TFTP/FTP/SMTP/POP3 (`services/files.py`), DHCP option 82;
   - devices: Cisco ASA (`cli/asa.py`) and FortiGate (`cli/fortigate.py`) selected by `DeviceModel.dialect`,
     WLC + lightweight AP (`devices/wlc.py`), IoT (`devices/iot.py`);
   - labs 13-19, classroom mode (`core/classroom.py`, `gui/classroom.py`, TCP 47900), failed-check hints
     (`core/diagnose.py`);
   - packet analyzer (`gui/capture_panel.py`, `core/pcap.py` writes real wire formats), physical view
     (`Device.location`, `Link.media`/`length_m`, copper > 100 m keeps the link down), terminal highlighting,
     next-keyword hint and Ctrl+F command search (`gui/terminal_tools.py`; the terminal tab is now a page
     widget, use `dlg.terminal.parentWidget()` with `tabs.setCurrentWidget`);
   - update checker (`gui/updater.py`); packaged self-test `--self-test <dir>` run by CI on all three OSes
     (screenshots uploaded as artifacts); CI tests Python 3.11-3.15;
   - EIGRP for IPv6 (`v6igp.Eigrp6`) and IS-IS for IPv6 (TLV 236 in `isis.py`), MPLS L3VPN (VPNv4 in
     `bgp.py`, VPN labels / `_send_vpn` in `router.py`), RSVP-TE (`routing/te.py`, `TunnelPort.tmode == "te"`;
     note `Port.mode` is the switchport mode, do not reuse it), secondary IPv4 addresses (`Port.ip2`).
6. **0.5.0, DDoS**: `devices/botnet.py` (category "attack"), `security/ddos.py` (`Attack`, `FloodTag`,
   `DdosMonitor` = `topology.ddos`, server `guard()`), `gui/ddos_panel.py` (attacks, provider protection,
   server guard, Tools → Load and DDoS); uRPF/null routes on every vendor, Cisco TCP intercept, cloud
   scrub/RTBH/FlowSpec (`Internet.protect`); lab checks `available`/`ddos`, directives `@ddos`/`@isp`/`@attack`;
   labs 20-25; docs `docs/*/ddos.md` (help topic "ddos"). DNS switching: `Internet.zones` (DNS hosting,
   TTL), `shield` sends the domain to the reverse proxy 198.51.100.200 (`Internet._shield`); clients cache
   records with a TTL (`Host.dns_expiry`, `services.dns.cached`); botnets can attack a domain name.
7. **0.5.0, Malware**: `security/malware.py` (families smb-worm, ransomworm + kill switch, iot-botnet,
   trojan + C2; `sec(dev)` host state, `dev.infection`, `MalwareMonitor` = `topology.malware`, `outbreak()`
   what-if on a copy), host CLI in `cli/hostsec.py` (netsh advfirewall, sc, wusa, wmic qfe, MpCmdRun, wbadmin;
   ufw, clamav), Cisco `ip ips`, cloud update.example/c2.example, `gui/malware_panel.py` (Security tab,
   Tools → Network infection); checks clean/immune/outbreak/c2blocked, `@sec` directives; labs 26-30;
   docs `docs/*/malware.md` (help topic "malware"). SambaCry (`samba-worm`, 445) and `ssh-worm` (22) target
   Linux (sec flags samba/ssh_weak/fail2ban); IPS also on FortiGate (`config ips sensor`) and Juniper IDP.
8. **0.5.0, L2 attacks**: `security/l2attack.py` (arp-spoof, mac-flood, stp-root; `L2Attacker` in
   `devices/attacker.py`, switch state `l2sec()`, `intercepted_by()`), switch hooks in `devices/l2.py` (DAI,
   BPDU/Root Guard, CAM overflow), Cisco `ip arp inspection`/`ip source binding`/`spanning-tree bpduguard`,
   `gui/l2attack_panel.py`; check `mitm`, directive `@l2`; labs 31-33; docs `docs/*/l2.md` (topic "l2").
9. **0.5.0, SIEM** (item 4): `core/siem.py` aggregates the DDoS/malware/L2 monitors + device syslog buffers
   into `alerts()`/`events()`; `gui/siem_panel.py` (Tools → Monitoring, Ctrl+Shift+M); lab 35; docs
   `docs/*/siem.md` (help topic "siem"). Also: router/switch `pps_limit` (DDoS by packets/s); ASA/FortiGate
    `conn_max` connection table overflows under a SYN flood (`ddos.firewall_syn_protected`): ASA
    `set connection embryonic-conn-max`, FortiGate `config firewall DoS-policy`.
10. **0.5.0, attack-and-defend class** (item 5): `TeacherClass.set_attacks()` broadcasts start/stop to every
    student; the student applies it with `siem.set_all_attacks()` and reports its SIEM alert count back;
    `Roster.alerts()`/`Student.status`, RosterPanel status column + attack buttons.
11. **0.7.0, network automation (NetOps)**: `core/automation/` (no Qt), all built on the vendor-neutral
    `to_config()` dict and `create_cli()`, so every feature works for every vendor:
    - `configdiff.py` (`diff_config` flattens two config dicts to dotted-path leaf changes; `diff_text`);
    - `archive.py` (`ConfigArchive` on `dev._config_archive`, max 20; `checkpoint`/`rollback`/`set_golden`/
      `drift`; round-trips in persistence as `device["archive"]`);
    - `jobs.py` (`AutomationJob` = template with `{{var}}` + `targets` (`name`/`category:`/`vendor:`/`*`);
      `dry_run` on a cloned topology (like `outbreak`), `run` checkpoints then pushes via `create_cli`;
      `_has_error` uses specific markers so Cisco syslog `%SYS-...` is not a false error; saved in
      `topology.jobs`);
    - `datamodel.py` (RESTCONF/NETCONF-like `get_path`/`set_path`/`delete_path`/`commit`; **dotted** paths
      because interface names contain `/`).
    Shared CLI in `cli/configmgmt.py`, wired native per vendor: Cisco `archive config`/`show archive`/
    `show archive config differences`/`configure replace`; Juniper `commit` archives, `rollback <N>` from
    history; Huawei `save`/`compare configuration`/`rollback configuration`; Extreme `save` auto-archives;
    MikroTik via the panel. `gui/automation_panel.py` (Tools → Automation, Ctrl+Shift+A; Configuration/Jobs/
    Data-model tabs). Docs `docs/*/automation.md` (help topic "automation"); labs 36-38 (`labs_automation.py`).
12. **0.8.0, observability & diagnostics**: `core/observability.py` (no Qt): `FlowCollector`
    (`topology._flows`, opt-in `start/stop`, subscribes to `frame_delivered`, aggregates IP 5-tuples into
    `Flow` records — observes every link, like sampling everywhere; bytes are a nominal per-packet estimate);
    `interface_stats` (per-port `tx_frames`/`rx_frames`); `connectivity_report` (runs a real ping, then reuses
    `diagnose.ping_hints` to explain a failure). `gui/observability_panel.py` (Tools → Observability,
    Ctrl+Shift+O; Flows/Interfaces/Connectivity-doctor tabs). Docs `docs/*/observability.md` (help topic
    "observability"). No new labs (it is a diagnostic toolset; helps with labs 11-12). Flows are runtime-only
    (not persisted).
13. **0.9.0, multicast (widen the networks, part 1)**: IP multicast end to end. `addresses.multicast_mac`
    (RFC 1112 01:00:5e + low 23 bits); `packets.IgmpPacket` (report/leave/query, PROTO_IGMP=2). IpStack
    gains `on_multicast` (default: `_deliver_local` to a joined group — this is how routers still receive
    OSPF/RIP/EIGRP, so do NOT break that) and `_send_multicast` (originate out every multicast-capable
    interface). Host: `mcast_groups`/`mcast_rx`, `join_group`/`leave_group` (send IGMP reports),
    `accepts_mac` for the group MAC, `on_multicast` counts data, `send_multicast(group, count, interval_ms)`.
    Switch (`devices/l2.py`): `igmp_snooping` (default on), `mcast_snoop` table; `_igmp_snoop` learns member
    ports from reports and forwards reports to `_mrouter_ports` (peers with `mcast_routing` on); `_mcast_targets`
    limits a group frame to member+mrouter ports (224.0.0.x link-local always floods). Router: `mcast_routing`
    (persists), `mroute` (group -> oif set), `on_multicast` learns oifs from IGMP and replicates data (ttl-1,
    not back out the incoming port = simplified RPF); `accepts_mac` listens to all groups when routing on.
    Cisco CLI: global `ip multicast-routing`, interface `ip pim sparse-mode`/`dense-mode`/`ip igmp join-group`,
    `show ip mroute`/`show ip igmp groups` (render_running emits `ip multicast-routing`). GUI
    `gui/multicast_panel.py` (Tools -> Multicast, Ctrl+Shift+U; join/leave, stream, routing toggle, snoop+mroute
    tables). Docs `docs/*/multicast.md` (help topic "multicast"); labs 36-38 unchanged (no new lab — would need
    a new check type). The distribution tree is computed from IGMP membership (like STP is computed centrally);
    PIM join/prune, RP/SPT and IGMP queriers are not sent as packets.
14. **0.10.0, VXLAN (widen the networks, part 2)**: L2-over-L3 overlay. `packets.VxlanPacket` (vni + inner
    EthernetFrame), `VXLAN_PORT=4789`. VTEP lives on the Switch: `vxlan` (vni -> {"vlan", "peers":[ip]}),
    `vtep_src` (local underlay IP), `vxlan_remote` ((vni,inner MAC)->peer IP, flood-and-learn). `__init__`
    binds UDP 4789 to `_vxlan_receive` (decap + inject via `_flood_local`, which forwards to local members
    only so there is no re-encap loop + learns the remote MAC). `_vxlan_egress` runs at the END of the switch
    receive loop: a bridged frame in a VNI-mapped VLAN is encapsulated (inner frame untagged, in UDP in IP
    from vtep_src) to the learned peer for a known unicast, else to every peer (ingress replication). Config
    round-trips (`vxlan`/`vtep_src` in the switch dict). GUI `gui/vxlan_panel.py` (Tools -> VXLAN,
    Ctrl+Shift+X; set source, add VNI->VLAN mappings + peers, watch learned remote MACs) is the config surface
    (vendor neutral, like MikroTik's panel config). Docs `docs/*/vxlan.md` (help topic "vxlan"). Tests
    `tests/test_vxlan.py`. **Simplified**: static flood-and-learn only — no EVPN BGP control plane (MAC/IP
    advertisement, ARP suppression, distributed gateway), no inter-VNI L3 gateway, and no NX-OS `interface
    nve` CLI yet (panel only). These are the obvious next steps if "widen the networks" is revisited.
15. **0.11.0, EVPN control plane for VXLAN**: Switch gains `evpn` (flag, persists), `evpn_local`
    ((vni,mac)->ip advertised), `evpn_arp` ((vni,ip)->mac remote, for suppression). In `_vxlan_egress`, when
    evpn is on: `_evpn_local_learn` records the local MAC (+IP from an ARP's sender fields) and pushes it to
    each peer VTEP via `_peer_vtep` (found through `self.engine.topology` by `vtep_src`) ->
    `_evpn_remote_learn` (fills the peer's `vxlan_remote` so unicast is targeted, no flood, + `evpn_arp`);
    `_evpn_arp_suppress` answers an ARP request locally from `evpn_arp` instead of flooding the overlay.
    Advertisement is computed/pushed directly between VTEPs (like STP), NOT real BGP l2vpn-evpn updates;
    no type-3/5 routes, no anycast gateway, no inter-VNI routing. GUI: EVPN checkbox in the VXLAN panel.
16. **0.12.0, NX-OS-style VXLAN CLI** (Cisco, switch only): `interface nve1` -> config-nve ->
    `member vni N` -> config-nve-vni (new modes in PROMPTS/negate_modes/parent_modes). Handlers
    `enter_nve`/`nve_source`/`nve_evpn`/`nve_member`/`nve_peer`/`vn_segment` + `show_nve_peers`/`show_nve_vni`.
    `interface nveN` matched by new `parser.NveArg`; `vn-segment` added to config-vlan (uses `self.vlan_ctx`);
    `source-interface` resolves an interface's IP to `vtep_src`; `host-reachability protocol bgp` sets evpn.
    render_running emits the vlan/vn-segment + `interface nve1` block so `show run` + startup replay
    round-trip. Tests in `tests/test_vxlan.py`; a `switch` example in docs/*/vxlan.md (reader guidance —
    not doc-tested since vxlan.md is not a vendor page; the CLI is covered by the unit test instead).
17. **0.13.0, IPv6 multicast (MLD / PIM6) + multicast lab + `mcast` check**: mirrors the IPv4 multicast
    work in the IPv6 stack. `stack/ipv6.py`: MLD types (130/131/132), `on_multicast6(pkt, port)` hook
    (default: deliver to a joined group so NDP keeps working); `handle_ip6_frame` routes multicast through
    it. Host: `mcast_groups6`/`mcast_rx6`, `join_group6`/`leave_group6` (send MLD reports via `_mld`),
    `extra_groups6`, `on_multicast6` (counts data, ignores MLD control), `send_multicast6`; persists
    `mcast_groups6` and re-announces on load. Router: `mcast_routing6` (persists, separate from v4), `mroute6`,
    `on_multicast6` (learn oifs from MLD, replicate data hlim-1). Switch `_igmp_snoop` refactored to
    `_snoop_membership` handling both IGMP (IPv4) and MLD (IPv6); `_mrouter_ports` checks either routing flag.
    Cisco `ipv6 multicast-routing` (handler `ipv6_multicast_routing`, render_running emits it). Multicast
    panel routes an IPv6 group (contains `:`) through the v6 methods; routing toggle sets both flags. New lab
    check **`mcast <src> <group> <member>`** (`lab._mcast`, NEED 3) — streams and verifies receipt, v4 or v6;
    lab **39** (`tools/labs_multicast.py`, `make_labs.py` wired in). Tests `tests/test_multicast6.py` +
    `mcast`/lab tests in `test_multicast.py`. Docs `docs/*/multicast.md` gained MLD/PIM6 + lab sections.
    Simplified like IPv4: MLD queriers, membership timers and real PIM6 packets are not modelled.
18. **0.14.0, packet-analyzer decode of VXLAN / IGMP / MLD**: `packets.IgmpPacket` got `label = "IGMP"`
    (so the analyzer's protocol column and display filter recognise it) and a clearer `layer_lines`
    (IGMP type codes). `VxlanPacket.summary`/`layer_lines` now show the inner frame, and
    `EthernetFrame.layers()` recurses into a tunnelled VXLAN frame, prefixing its layers with "Inner ".
    `EthernetFrame._label` maps ICMPv6 types 130/131/132 to "MLD". `core/pcap.py` now writes a real IGMP
    v2 message (type/checksum/group) and a real 8-byte VXLAN header + the encapsulated inner frame, so a
    saved .pcap decodes in Wireshark. Tests: analyzer-decode cases in `test_multicast.py`/`test_vxlan.py`.
19. **0.15.0, QoS-queue visualization**: `gui/qos_panel.py` (Tools -> QoS queues, Ctrl+Shift+Q). Reads the
    existing `device.qos` policies and per-port `qos_in`/`qos_out` bindings (vendor neutral) and shows, per
    interface, each traffic class with its live `matched`/`dropped`/`bytes` counters and a drop-rate bar
    (green/orange/red). Wired in `main_window` (menu/dock/shutdown); i18n EN added (note: the QoS "class"
    column uses the key "Класс трафика" because "Класс" already maps to "Classroom"). Test
    `test_gui.py::test_qos_panel_shows_classes_and_counters`. Docs: a QoS-queues section + shortcut in
    `docs/*/guide.md`. **SD-WAN / SRv6 from the same list item were deliberately NOT built**: each is a full
    new L3 technology (SRv6 would touch the hot IPv6 forwarding path; SD-WAN is policy-based path selection)
    on a par with the VXLAN effort, and they were "could add later" ideas — deferred to keep the suite green
    rather than ship a fragile or UI-less half-feature. (Both built in 0.17.0 — see item 21.)
20. **0.16.0, pedagogy — "what next" guided hints in labs**: `core.lab.next_step(topology, lab, lang)`
    (no Qt) returns `(done, step_number, step_text, hint)` — the first failing check framed as a single
    step, with the top `diagnose.hints_for` hint; `done` when all pass. The lab panel got a **"Что дальше?"
    / "What next?"** button + a coloured step label (`gui/lab_panel.py`): it points at the one next action
    ("Step N of M …") and shows 🎉 when complete. Builds on the existing per-check 💡 hints. i18n EN added
    (watch tr()'s first param is named `text` — the step template uses `{what}`, not `{text}`, to avoid a
    kwarg clash). Tests: `test_lab.py::test_next_step_guides_to_first_failure`,
    `test_gui.py::test_lab_panel_what_next_button`. Docs: a "What next?" note in `docs/*/guide.md`.
    (Interactive click-through walkthroughs beyond this step-hint were not added — the step guide covers the
    "what next" intent; a full scripted tour could follow later.)  (Added in 0.17.0 — see item 21.)
21. **0.17.0, SD-WAN + SRv6 and the interactive lab tour** (the items deferred from 0.15.0 / 0.16.0):
    - **SRv6** (`core/routing/srv6.py`): `IPv6Packet` gained an optional `srh` field (`Srh(remaining, final)`
      segment list). Router gets `srv6_locator` + `srv6_policies` (name -> `Srv6Policy(name, dst prefix,
      [SID,...])`) + `srv6_stats`. `stack/ipv6.send_ip6` calls `srv6.steer` at the ingress (wrap a packet
      whose dst matches a policy: dst := first SID, attach SRH); `handle_ip6_frame` runs `srv6.on_endpoint`
      when a forwarding router owns the active SID (End behavior: advance to the next SID, hlim-1; the last
      segment restores `final` and routes natively). The forward rebuild now carries `pkt.srh`. The analyzer
      shows the SRH via `IPv6Packet.layer_lines`. Computed, not signalled — no IS-IS/BGP SID advertisement,
      TI-LFA, flavors or uSID.
    - **SD-WAN** (`devices/router.py`): `sdwan` = list of policies `{name, match (prefix), paths:[{nexthop,
      label, loss, latency, sla_loss, sla_latency}]}`. `route_lookup` consults `_sdwan_resolve` first (PBR
      overriding the FIB): the longest-matching policy's first SLA-compliant, on-link-reachable path wins,
      else the first reachable path (brown-out); `_sdwan_active` records the chosen index for the panel.
      Reuses the normal ARP/send path. Both round-trip in `to_config`/`apply_config` and reset in
      `reset_protocols`.
    - GUI `gui/sdwan_panel.py` (Tools -> SD-WAN and SRv6, **Ctrl+Shift+G** — Ctrl+Shift+W is the analyzer).
      One router-selected panel, two sections: SD-WAN (policies + paths, editable loss/latency spin boxes to
      demo failover, `★` on the active path) and SRv6 (locator, policies with SID lists, live counters).
      Vendor neutral like the VXLAN panel; no SRv6/SD-WAN CLI dialect yet (the panel is the config surface,
      as VXLAN started in 0.10.0).
    - **Interactive lab tour** (`core.lab.tour_steps` -> `[{n,total,text,ok,detail,hint}]`;
      `gui/lab_panel.LabTour` dialog + "Пошаговый тур"/"Step-by-step tour" button). Pages through every check
      in order with live ✔/✘, detail and hint; "To the next unmet" jumps to the first failing objective and
      "Re-check" re-evaluates. This is the scripted walkthrough left open at the end of 0.16.0.
    - Tests `tests/test_sdwan.py`, `test_lab.py::test_tour_steps_lists_every_objective_with_status`,
      `test_gui.py` (SD-WAN/SRv6 panel + lab tour dialog). Docs `docs/*/sdwan.md` (help topic "sdwan") +
      guide sections. 523 tests. (SD-WAN caveat: PBR lives in `route_lookup`, so uRPF's `route_lookup(src)`
      also sees it — fine unless a source address matches an SD-WAN `match` prefix; no lab combines them.)
22. **0.18.0, SD-WAN / SRv6 Cisco CLI, BFD, SRv6-in-pcap and labs 40-41** (the follow-ups to 0.17.0):
    - **Native Cisco CLI** for the SRv6 / SD-WAN config that was panel-only in 0.17.0 (flat global commands, no
      new config sub-mode — they round-trip through `render_running`): `segment-routing srv6 locator <v6/len>`,
      `segment-routing srv6 policy NAME destination <v6/len>` / `segment-routing srv6 policy NAME segment-list
      <SID ...>`; `sdwan policy NAME match A.B.C.D/len` / `sdwan policy NAME path NH [transport LABEL | sla loss
      N latency N | loss N latency N]` (`no ... path NH` / `no sdwan policy NAME`). `show segment-routing srv6`
      and `show sdwan policy` (`*` marks the active path). All in `cli/cisco.py` (handlers `srv6_*` / `sdwan_*`,
      tree additions in `config`, render in `render_running`).
    - **BFD** (`devices/router.py`): `router.bfd` = next-hop IP str -> {min_tx, min_rx, multiplier}, round-trips
      in `to_config`/`apply_config`, reset in `reset_protocols`. `Router._bfd_up(ip)` is computed liveness: our
      on-link port up AND the neighbour interface that owns `ip` is up in the topology — so it catches a
      **far-end** failure reached through an intermediate switch, which plain link state misses. SD-WAN
      `_sdwan_resolve` withdraws a path whose nexthop has a down BFD session. FHRP object tracking: `FhrpGroup.track`
      = (BFD neighbour IP, decrement); `Fhrp.eff_priority` subtracts the decrement when the session is down, so
      the active router steps down (HSRP/VRRP failover). CLI: global `bfd neighbor <ip> [interval T min_rx R
      multiplier M]`, interface `standby|vrrp <g> track bfd <ip> [decrement N]`, `show bfd neighbors`. Computed,
      not signalled (no BFD control packets). GUI: a **BFD** column in the SD-WAN panel table (checkbox per path
      toggles a session; ▲/▼ show neighbour state).
    - **SRv6 SRH written to .pcap** (`core/pcap.py` `ipv6_bytes`): when an `IPv6Packet` carries an `srh`, a real
      Routing Extension Header (next header 43, routing type 4, RFC 8754 — segment list reversed so SL[0] is the
      final destination) is inserted before the upper layer, so a saved capture decodes the segment list in
      Wireshark (like the VXLAN pcap in 0.14.0). The analyzer already showed the SRH as a layer (0.17.0).
    - **New lab checks** `srv6 <ingress> <dst6>` (reachable AND actually steered: `srv6_stats["steered"] > 0`)
      and `sdwan <router> <dst> <primary_nh>` (primary preferred when healthy AND fails over to a backup when the
      primary breaches its SLA — tested non-destructively by briefly raising the primary's loss and restoring it)
      in `core/lab.py` (`_srv6`, `_sdwan`; added to `CHECK_TYPES` / `NEED`). Labs **40-srv6** and **41-sdwan**
      (`tools/labs_sdwan.py`, wired into `make_labs.py`); 41 labs total.
    - Tests: `tests/test_sdwan.py` (CLI round-trips, BFD far-end failover, FHRP BFD tracking, BFD/track
      persistence, SRH-in-pcap), `test_lab.py::test_sdwan_check_verifies_preference_and_failover`, `test_gui.py`
      (BFD toggle). Docs `docs/*/sdwan.md` gained CLI + BFD + SRv6-pcap sections.
23. **0.19.0, SD-WAN / SRv6 / BFD native CLI on the other four vendors** (the follow-up to 0.18.0, which was
    Cisco-only): Huawei VRP, Juniper Junos, Extreme EXOS and MikroTik RouterOS each got a native dialect for the
    same vendor-neutral device state (`srv6_locator`/`srv6_policies`, `sdwan`, `bfd`, `FhrpGroup.track`).
    - Shared state setters moved to `cli/base.py` (`srv6_locator_set`, `srv6_policy_dest_set`,
      `srv6_policy_seglist_set`, `srv6_policy_del`, `bfd_neighbor_set`, `sdwan_pol`, `sdwan_match_set`,
      `sdwan_path_set`, `sdwan_policy_del`, `srv6_show_lines`, `sdwan_show_rows`); the four new dialects wrap
      them, so behaviour and persistence are identical (Cisco keeps its own tested handlers). Nothing in the
      core/engine/persistence changed — 0.18.0 already round-tripped `srv6`/`sdwan`/`bfd` through
      `to_config`/`apply_config`, so the whole feature is CLI parse + native render + show commands.
    - **Huawei** (`system-view`, flat): `segment-routing ipv6 locator|policy …`, `sdwan policy … match|path …`,
      `bfd session peer-ip … min-tx-interval … min-rx-interval … detect-multiplier …`; `display
      segment-routing ipv6 | sdwan policy | bfd session all`; interface `vrrp vrid N track bfd peer-ip <ip>
      reduced <n>`. Rendered in `render_current` via `_vrp_overlay_lines` / shared `_overlay_sdwan_lines`.
    - **Juniper** (candidate config, handlers edit `self.candidate` dict then `commit` → `apply_config`):
      `set protocols srv6 locator|policy …`, `set protocols sdwan policy … match|path … [transport|sla|metric]`,
      `set protocols bfd neighbor <ip> minimum-interval T multiplier M` (+ `delete` forms); `show srv6 | sdwan
      policy | bfd session`; VRRP `vrrp-group N track bfd-liveness <ip> priority-cost <n>` (parsed in
      `cfg_vrrp`). Rendered as a curly `protocols { srv6/sdwan/bfd { … } }` block merged into the existing
      protocols block (`_junos_overlay_block`, same insert-or-create logic as isis).
    - **Extreme EXOS** (flat): `configure srv6 locator|policy …`, `configure sdwan policy … match|path …`,
      `configure bfd neighbor <ip> interval T min-rx R multiplier M`; `delete srv6|sdwan|bfd …`, `unconfigure
      srv6 locator`; `show srv6 | sdwan | bfd`; `configure vrrp vlan V vrid N track-bfd <ip> reduce-priority
      <n>`. Rendered in `show_config` via `_exos_overlay_lines`.
    - **MikroTik** (menu paths): `/routing srv6 set locator=`, `/routing srv6 policy add name= dst= sids=`,
      `/routing sdwan policy add name= match=`, `/routing sdwan path add policy= nexthop= transport= sla-loss=
      sla-latency=`, `/routing bfd session add peer-address= …`; each with `print`/`remove`; `/interface vrrp
      set <name> track-bfd= track-cost=`. Rendered in `export` via `_export_overlay`.
    - Tests `tests/test_sdwan_vendors.py` (parametrized over the four vendors: CLI configures state, persistence
      round-trips, native show/export shows it; + VRRP BFD-tracking parse & persist). `tools/gen_docs.py`
      regenerated the vendor command tables; `docs/*/sdwan.md` gained a "Native CLI on every vendor" section.
      540 tests.
24. **0.20.0, SD-WAN / SRv6 / BFD native CLI on the two firewalls** (the follow-up to 0.19.0): Cisco ASA and
    FortiGate are both `category == "router"` → `Router` instances, so they already carry the vendor-neutral
    `srv6_locator`/`srv6_policies`/`sdwan`/`bfd` state; this is pure CLI parse + native render + show, nothing
    in the core changed. Both wrap the shared `cli/base.py` helpers (`from . import base as _base`).
    - **Cisco ASA** (`cli/asa.py`, a `TreeSession`): IOS-style flat global commands in config mode —
      `segment-routing srv6 locator <v6/len>` / `… policy NAME destination|segment-list …`; `sdwan policy NAME
      match <A.B.C.D/len>` / `… path NH [transport L | sla loss N latency N | loss N latency N]`; `bfd neighbor
      <ip> [interval T min_rx R multiplier M]` (all `no`-negatable, bare `no … locator` clears). Show:
      `show segment-routing srv6`, `show sdwan [policy]`, `show bfd [neighbors]`. Rendered into
      `show running-config` via module `_asa_overlay_lines(d)`. Handlers `srv6_loc/srv6_dest/srv6_seglist/
      srv6_del/sdwan_match/sdwan_path/sdwan_del/bfd_nb` + `show_srv6/show_sdwan/show_bfd`, `_e` → `ERROR: …`.
    - **FortiGate** (`cli/fortigate.py`, a `CliSession`): FortiOS `config`/`edit`/`set`/`next`/`end` tables.
      To fit the one-level table machinery without FortiOS's real deep nesting, the three features are modelled
      as flat tables in `OVERLAY_TABLES` (`router srv6` [direct set-level], `router srv6-policy`,
      `system sdwan-policy`, `system sdwan-path` [one edit per path, keyed by next hop, with `set policy`],
      `router bfd-neighbor`) that route straight to `_base` instead of the `extra["forti"]` tables — so
      persistence is the device state and `show` regenerates each block from it (`_show_overlay`,
      `_overlay`/`_overlay_commit`/`_overlay_delete`, added to the full `show` when non-empty). ASA/FortiGate
      have no VRRP-BFD tracking (they do failover/clustering, not a tracked FHRP group) — by design.
    - Tests: `cisco-asa5506` and `fortigate-60f` added to `tests/test_sdwan_vendors.py` CASES (state lands,
      persists, native show shows it). `docs/*/sdwan.md` "Native CLI on every vendor" gained ASA + FortiGate
      blocks. ASA/FortiGate are not in `DOC_VENDORS`, so no generated command tables. 542 tests.
25. **0.21.0, real BFD control packets**: BFD liveness, computed from topology interface state until now, is
    now driven by actual packets when both ends run BFD. `core/routing/bfd.py`: `BfdPacket` (state/discriminators/
    intervals/mult, `label="BFD"` + `summary`/`layer_lines` so the analyzer decodes it) and a per-router `Bfd`
    manager (`dev.bfd_proto`, created in `Router.__init__`, reset in `reset_protocols`). It keeps one
    `BfdSession` per configured neighbour (`dev.bfd` is still the persisted config dict — the manager is
    runtime-only), self-arms a periodic timer (`_arm`/`_periodic`, interval = min configured `min_tx`, like
    `Fhrp`), and each tick sends a control packet (single-hop, UDP 3784, via `dev.send_udp(..., src=port.ip.ip)`)
    and runs the detection timer (`remote_mult × max(remote_tx, our min_rx)`). `receive` (dispatched in
    `deliver_protocol` on UDP dport 3784) runs the Down→Init→Up state machine; on a state change `_notify`
    calls `routes_changed` + `fhrp.tick` so SD-WAN path choice and FHRP tracking react. **Backwards-compatible
    hybrid:** `Bfd.up(ip)` returns None until packets arrive, and `Router._bfd_up` uses the real session verdict
    only then, otherwise falls back to the old computed liveness — so single-ended configs (and every existing
    test/lab that just sets `r1.bfd=…`) behave exactly as before; a session only comes up when the far end also
    runs BFD. Armed from the CLI setters (`cli/base.bfd_neighbor_set`, Cisco `bfd_neighbor`), from `apply_config`
    (load) and from `link_state_changed`. `core/pcap.py` serialises a real 24-byte RFC 5880 control packet
    (state/discriminators/intervals) so a capture decodes in Wireshark. The per-vendor `show bfd` renderers were
    unchanged — they already print `dev._bfd_up(ip)`, which now reflects the packet-driven session. Tests in
    `tests/test_sdwan.py` (session comes up from the handshake; detection timer fails and recovers; single-ended
    fallback; pcap serialisation). 546 tests.
26. **0.22.0, BFD echo mode + authentication + a dedicated BFD lab** (items 1-2 of the "next time" list):
    - **Echo + auth** in `core/routing/bfd.py`: `BFD_ECHO_PORT=3785`; a configured session also sends an echo
      packet (`BfdEcho`) the peer loops straight back (`echo_receive`), and `_detect` additionally fails the
      session when echoes stop (only once the first echo has returned). Authentication is a per-neighbour dict
      `{"type": md5|sha1|simple, "keyid", "key"}` (`auth_tuple()` normalises it): the control packet carries it
      and `receive` discards a packet whose auth does not match (A-bit set in the pcap, Simple Password section).
      With auth or echo configured the session is **strict** — `Bfd.up(ip)` never falls back to computed
      liveness, so a key mismatch really drops it. Cisco CLI: `bfd neighbor <ip> echo` and `bfd neighbor <ip>
      authentication (md5|sha1|simple) key WORD [key-id N]`; `show bfd neighbors` gained Echo/Auth columns;
      round-trips through `render_running` + `to_config`. (Still no echo on the other vendors' CLI, and no
      real MD5/SHA1 digest — the key is compared verbatim.)
    - **Lab 42-bfd** (`tools/labs_sdwan.py`, wired into `make_labs.py`): R1—SW1—R2 with R2 pre-configured for
      an **authenticated** BFD neighbour (key `netemu123`); the student configures R1's matching neighbour +
      key so the session comes up. New lab check **`bfd <device> <neighbour-ip>`** (`core/lab._bfd`, NEED 2):
      runs the engine and passes only when the real packet-driven session reaches Up. 42 labs total.
    - Tests: echo/auth in `tests/test_sdwan.py`; `tests/test_qos.py` unaffected. Docs `docs/*/sdwan.md`.
27. **0.23.0, QoS traffic shaping + a live shaper-queue gauge** (item 3): `security/qos.py` `QosClass` gained
    `shape_bps` (+ a `shaped` counter). Unlike policing (drop above the rate), **shaping** buffers a packet and
    re-sends it later: `apply()` runs a leaky-bucket shaper (`_shape`, state in `dev._qos_shapers` keyed by
    `(port, direction, policy, class)`), returns None to hold the packet, and schedules `dev.send_ip(pkt,
    in_port=None)` after the computed delay (re-sent with `in_port=None` so it skips `egress_filter` and is not
    re-shaped/re-NATed). A finite buffer (`SHAPE_MAX_BUFFER_MS=500`) tail-drops the overflow. `shaper_backlog(...)`
    returns the current buffered bytes for the panel. Cisco CLI `shape average <bps>` under `policy-map`/`class`
    (render in `show run` + startup replay). GUI `gui/qos_panel.py` gained a **Shaper queue** column: a live bar
    that fills as a burst arrives and drains at the shaped rate (the "animation", refreshed by the panel's 1 s
    timer). Tests `tests/test_qos.py` (buffers not drops; tail-drop when full; CLI round-trip). Docs
    `docs/*/guide.md` QoS section.
28. **0.24.0, EVPN type-3/type-5 routes + distributed anycast gateway (inter-VNI routing)** (item 4): extends the
    0.11.0 computed EVPN control plane (which had type-2 MAC/IP + ARP suppression) on the Switch (`devices/l2.py`).
    - **Type-3 (inclusive multicast)**: `evpn_imet` (vni -> set of peer VTEP IPs), advertised between VTEPs in
      `evpn_fabric_sync` (computed, like type-2). `_vxlan_egress` BUM replication now targets `_bum_peers` =
      static peers ∪ the type-3 members.
    - **Type-5 (IP prefix)**: `evpn_type5` (prefix str -> remote VTEP IP); each anycast-gateway leaf advertises
      its gateway subnets to peers. Shown in the panel's new **EVPN routes** table.
    - **Distributed anycast gateway**: `anycast_gw` (vlan -> "a.b.c.d/len") + a shared `anycast_mac`
      (default `0000.0c9f.f001`, identical on every leaf). `_apply_anycast_gw` creates an SVI per mapped VLAN
      with that IP + the anycast MAC and turns on `ip routing`; `svi_line_up` keeps a VXLAN-backed anycast SVI
      up over the underlay even with no local member port. Inter-VNI routing (IRB) across leaves works through
      the existing SVI + VXLAN datapath, made whole by two fixes: `svi_send` now runs `_vxlan_egress(routed=True)`
      so a routed frame reaches remote VTEPs (the `routed` flag skips EVPN host-learning / ARP-suppression so the
      gateway MAC is not learned as a host), and `_evpn_remote_learn` injects the remote host into the anycast
      SVI's ARP cache so routing into a VNI resolves from the control plane instead of flooding an overlay ARP.
      All of `anycast_gw`/`anycast_mac` round-trip in `to_config`/`apply_config` (SVIs rebuilt on load).
    - Config surface is `gui/vxlan_panel.py` (the vendor-neutral VXLAN config surface, like EVPN since 0.11.0):
      a "Distributed anycast gateway" row (gateway MAC + per-VLAN gateway address), an "Anycast GW" column in the
      VNI table, and the EVPN-routes (type-3/type-5) table. No NX-OS `fabric forwarding` CLI yet (panel only).
    - Tests `tests/test_vxlan.py` (`build_irb`: inter-VNI ping across leaves; type-3/type-5 present; anycast
      round-trips) + `test_gui.py` (anycast panel). Docs `docs/*/vxlan.md`. ~560 tests.

## Known gaps / ideas for next time (also listed in README "Limitations")
- CME and HSRP only on Cisco (Cisco technologies; VRRP everywhere) - by design.
- L3VPN and RSVP-TE only in the Cisco CLI; RSVP signalling is computed, not sent as packets.
- SD-WAN, SRv6 and BFD have a native CLI dialect on **every** router/switch vendor (Cisco 0.18.0; Huawei,
  Juniper, Extreme, MikroTik 0.19.0) **and both firewalls** (Cisco ASA + FortiGate 0.20.0) plus the
  `gui/sdwan_panel.py` panel. SRv6 is computed, not signalled (no IS-IS/BGP SID advertisement, TI-LFA,
  flavors or uSID); SD-WAN path selection is PBR in `route_lookup`. **BFD exchanges real control packets**
  (UDP 3784, Down→Init→Up state machine, detection timer; 0.21.0) when both ends run it — otherwise it falls
  back to computed liveness so single-ended demos keep working. **Echo mode (UDP 3785) and authentication**
  (md5/sha1/simple, per-neighbour key; strict, no computed fallback) landed in 0.22.0, Cisco CLI only; the key
  is compared verbatim (no real digest). VRRP BFD-object tracking is on every routing vendor (`FhrpGroup.track`);
  HSRP stays Cisco-only (a Cisco technology), and ASA/FortiGate do failover/clustering rather than a tracked
  FHRP group so they have no VRRP-BFD tracking.
- VXLAN EVPN has a computed control plane with type-2 (MAC/IP + ARP suppression), **type-3 (inclusive multicast)
  and type-5 (IP prefix)** routes, and a **distributed anycast gateway** for inter-VNI routing (0.24.0) —
  configured from `gui/vxlan_panel.py`, not real BGP l2vpn-evpn, and no NX-OS `fabric forwarding` CLI yet.
- QoS can police (drop above the rate) or **shape** (buffer + delayed re-send, finite buffer; 0.23.0, Cisco
  `shape average` CLI only); the shaper queue is visualised live in `gui/qos_panel.py`.
- STP is computed centrally (no max-age timers).
- Collaboration shares the project, not the running simulation (each peer simulates locally; last writer
  wins on concurrent edits of one device).
- Linux/macOS have never been run by hand; CI covers them (tests + packaged self-test with screenshots).
  Check the latest Actions run first.
- Lab texts: the Russian is the source, English sits in `tools/labs_en.py`. A new lab needs both;
  `make_labs.py` asserts the check counts match.
