# NetEmu

**English** · [Русская версия](README.ru.md)

An educational network simulator in the spirit of Cisco Packet Tracer. Devices from different vendors
are configured through their own CLI: Cisco IOS, MikroTik RouterOS, Juniper Junos, Huawei VRP and
Extreme EXOS, plus Windows and Linux command lines on the end hosts.

Written in Python with PySide6 (Qt). The simulation core has no Qt dependency. Builds for Windows,
Linux and macOS come from the same `netemu.spec` (GitHub Actions builds Windows and Linux; macOS is built locally).

![Multi-vendor network](docs/images/main.png)

| Cisco IOS CLI | Simulation mode |
|---|---|
| ![CLI](docs/images/cli.png) | ![Simulation](docs/images/simulation.png) |

| Lab with automatic checks (teacher mode) | Dark theme |
|---|---|
| ![Lab](docs/images/lab.png) | ![Dark theme](docs/images/dark.png) |

| DDoS: an overloaded link and the load monitor | Malware: a worm in the office and the infection monitor |
|---|---|
| ![DDoS](docs/images/ddos.png) | ![Malware](docs/images/malware.png) |

| Host security: updates, antivirus, services, backup |
|---|
| ![Security tab](docs/images/security.png) |

## Features

- **New in 0.24** (VXLAN EVPN type-3/type-5 + distributed anycast gateway): the EVPN control plane now also
  carries **type-3** (inclusive multicast, so BUM traffic reaches only the VTEPs that joined a VNI) and
  **type-5** (IP-prefix) routes, shown in the VXLAN panel. A **distributed anycast gateway** — the same
  gateway IP and MAC on every leaf — lets each leaf route locally, so hosts in **different VNIs route to each
  other across the fabric** (IRB).
- **New in 0.23** (QoS traffic shaping): a traffic class can now **shape** as well as police — `shape average
  <bps>` buffers packets and releases them at the rate instead of dropping them. The QoS-queues panel shows a
  live shaper-queue gauge that fills on a burst and drains at the shaped rate.
- **New in 0.22** (BFD echo mode + authentication, and a BFD lab): BFD sessions can run **echo mode** (the peer
  loops echo packets back) and **authentication** (md5/sha1/simple with a shared key) — a key mismatch drops
  the session. A new ready-made lab (42) has you bring up an authenticated BFD session.
- **New in 0.21** (real BFD control packets): when both ends run **BFD**, the routers now exchange real BFD
  control packets (UDP 3784) and run the Down → Init → Up state machine; a session drops when the detection
  timer misses `multiplier` packets. You can watch the packets in simulation mode, and a saved capture decodes
  as BFD in Wireshark. Single-ended setups still fall back to the computed check.
- **New in 0.20** (SD-WAN / SRv6 / BFD CLI on the firewalls): the SD-WAN, SRv6 and BFD configuration now has a
  native dialect on **Cisco ASA** (IOS-style, in `show running-config`) and **FortiGate** (FortiOS
  `config`/`edit`/`set` tables) as well — so every router, switch **and firewall** vendor configures it in its
  own command style.
- **New in 0.19** (SD-WAN / SRv6 / BFD CLI on every vendor): the SD-WAN, SRv6 and BFD configuration that was
  Cisco-only now has a native dialect on **Huawei, Juniper, Extreme and MikroTik** too — the same features,
  each in that vendor's own command style, with its own `display` / `show` / `print` / export. VRRP can track
  a BFD session on every vendor.
- **New in 0.18** (SD-WAN/SRv6 CLI, BFD and two new labs): SD-WAN and SRv6 now have a native **Cisco CLI**
  (`sdwan policy …`, `segment-routing srv6 …`, with `show sdwan policy` / `show segment-routing srv6`)
  alongside the panel. **BFD** detects a failed WAN neighbour even through an intermediate switch and
  withdraws the path (or steps down an HSRP/VRRP group that tracks it); SRv6 captures now save a real
  Segment Routing Header that Wireshark decodes. Ready-made labs **40 "SRv6"** and **41 "SD-WAN"** are added.
- **New in 0.17** (SD-WAN, SRv6 and a guided lab tour): **Tools → SD-WAN and SRv6** (`Ctrl+Shift+G`) adds
  policy-based forwarding per router. **SD-WAN** steers a destination prefix across several WAN uplinks and
  fails over to the next path when a path's loss or latency breaks its SLA. **SRv6** sends IPv6 traffic
  through an explicit list of segment IDs (waypoint End SIDs) carried in the packet, shown as a layer in the
  analyzer. The Lab panel also gains a **Step-by-step tour** that pages through every objective with its live
  status and hint.
- **New in 0.16** (guided labs): the Lab panel has a **What next?** button — it points at the first check
  still failing as "Step N of M" with a focused hint, so a learner always knows the single next action, and
  shows a 🎉 message once every check passes.
- **New in 0.15** (QoS queues): **Tools → QoS queues** (`Ctrl+Shift+Q`) visualises the QoS policies in
  effect — per interface, each traffic class with its live passed/dropped/bytes counters and a drop-rate bar.
- **New in 0.14** (packet analyzer): the analyzer now decodes IGMP, MLD and VXLAN. A captured VXLAN packet
  is expanded into its outer IP/UDP layers and the tunnelled inner frame; a saved `.pcap` carries real IGMP
  and VXLAN headers that open correctly in Wireshark.
- **New in 0.13** (IPv6 multicast): MLD membership, MLD snooping on the switch and PIM6-style routing
  (`ipv6 multicast-routing`) — the IPv6 counterpart of IGMP/PIM. A new lab-check type `mcast` verifies a
  stream reaches a receiver, and ready-made lab **39 "Multicast: routing group traffic"** uses it.
- **New in 0.12** (NX-OS-style VXLAN CLI): configure a VTEP from the switch CLI, not only the panel —
  `vlan 10 / vn-segment 5000`, `interface nve1` with `source-interface`, `host-reachability protocol bgp`
  (EVPN), `member vni` and `ingress-replication ... peer-ip`; inspect with `show nve peers` / `show nve vni`.
  It edits the same model as the panel and round-trips through `show running-config`.
- **New in 0.11** (EVPN control plane for VXLAN):
  - tick **EVPN** on a VTEP and it advertises its local MAC/IP bindings to the peer VTEPs up front
    (EVPN type-2 style), so remote MACs are known without data-plane flooding;
  - **ARP suppression**: a VTEP answers an ARP request locally from the EVPN table instead of flooding it
    across the overlay — much less broadcast noise in a stretched L2 domain;
  - toggle in Tools → VXLAN; the EVPN flag round-trips through the project file ([guide](docs/en/vxlan.md)).
- **New in 0.10** (VXLAN overlay):
  - **VXLAN**: a switch VTEP wraps L2 frames in VXLAN/UDP (VNI) and tunnels them to peer VTEPs over an
    L3 underlay, so hosts in one VNI share a single L2 domain (one subnet) across a routed core;
  - flood-and-learn with ingress replication: BUM traffic is copied to every peer, and each VTEP learns
    inner-MAC → remote-VTEP bindings so later unicast goes straight to the right peer;
  - Tools → VXLAN (`Ctrl+Shift+X`) to set the VTEP source, map VNI → VLAN, list peers and watch the learned
    remote-MAC table ([guide](docs/en/vxlan.md)). VTEP config round-trips through the project file.
- **New in 0.9** (multicast, widening the network):
  - IP multicast: hosts join groups with **IGMP**, switches restrict delivery to members with
    **IGMP snooping** (on by default), and routers forward streams between subnets with **PIM**-style
    routing that learns its outgoing interfaces from IGMP;
  - Cisco CLI `ip multicast-routing`, interface `ip pim sparse-mode` / `ip igmp join-group`, and
    `show ip mroute` / `show ip igmp groups`;
  - Tools → Multicast (`Ctrl+Shift+U`) to join/leave groups, send a stream, enable multicast routing and
    watch the snooping and mroute tables ([guide](docs/en/multicast.md)).
- **New in 0.8** (observability and diagnostics):
  - flow analytics (NetFlow-style): watch IP flows across the network and the top talkers (source,
    destination, protocol, packets, volume); opt-in so there is no cost when off;
  - interface telemetry: live per-port frame counters (sent/received) and link state;
  - a connectivity doctor: pick a source and a destination and it runs a real ping, then — if it fails —
    walks the packet's path and names the cause (interface down, no gateway, no ARP, no route, an ACL …);
  - Tools → Observability (`Ctrl+Shift+O`) with Flows, Interfaces and Connectivity-doctor tabs
    ([guide](docs/en/observability.md)).
- **New in 0.7** (network automation / NetOps):
  - configuration management for every vendor: config checkpoints, rollback, a golden config with drift
    detection and a structured config diff — in the native CLI (`archive config` / `configure replace` on
    Cisco, `rollback` on Juniper, `compare configuration` / `rollback configuration` on Huawei) and in the
    Automation panel for all of them;
  - automation jobs (Ansible-lite): push a templated set of CLI commands with variables to many devices at
    once (targets by name, `category:` or `vendor:`), with a dry-run that previews the diff on a copy of the
    network and an idempotent apply;
  - a RESTCONF/NETCONF-like data model: read the configuration as a tree and GET a value by path or edit a
    candidate and commit it;
  - Tools → Automation (`Ctrl+Shift+A`) with Configuration, Jobs and Data-model tabs; jobs and the config
    archive are saved in the project ([guide](docs/en/automation.md));
  - 3 new labs (36–38): configuration rollback, drift from golden, bulk configuration with a job.
- **New in 0.6** (security training):
  - DDoS attacks of any power from a Botnet device: UDP/ICMP/SYN/HTTP floods, Slowloris, DNS/NTP
    amplification; a load monitor and red overloaded cables show where the network breaks;
  - DDoS defences on every level: ACLs, policing, uRPF (BCP 38) and null routes on every vendor, Cisco TCP
    intercept, SYN cookies, per-IP limits, a JS challenge and connection limits on servers; scrubbing, RTBH
    and FlowSpec at the provider; switching a domain's DNS record to the provider's protection service
    (reverse proxy, TTL-aware client DNS caches) ([guide](docs/en/ddos.md));
  - malware: an SMB worm, a ransomware worm with a kill switch, a Mirai-style IoT botnet, a C2 trojan, plus
    Linux families (SambaCry over Samba, an SSH brute-force worm) spread with real packets through routing,
    ACLs, NAT and IPS;
  - malware defences on hosts (updates, antivirus signatures, services, host firewall, backups: Security
    tab, `netsh advfirewall`, `sc`, `wusa`, `MpCmdRun`, `wbadmin`, `ufw`, ClamAV) and in the network
    (segmentation, IPS on Cisco IOS, FortiGate and Juniper, egress filtering, DNS sinkhole); an infection monitor
    ([guide](docs/en/malware.md));
  - LAN (layer-2) attacks from a LAN attacker device, with real frames: ARP spoofing (MITM), MAC flooding
    and STP root takeover; switch defences — Dynamic ARP Inspection (`ip arp inspection`, `ip source
    binding`), port security, DHCP snooping, BPDU Guard and Root Guard; a LAN-attack monitor
    ([guide](docs/en/l2.md));
  - a SIEM (Tools → Monitoring): one pane of glass that correlates events from every device and the DDoS,
    malware and L2 monitors into ranked alerts with advice ([guide](docs/en/siem.md));
  - attack-and-defend classroom mode: the teacher launches attack waves on every student's network at once
    and the roster shows each student's live status (under attack / alert / clear) from their SIEM;
  - 16 new labs (20–35): six on DDoS, six on malware, three on L2 attacks and a SIEM find-the-attack lab;
    new lab checks `available`, `ddos`, `clean`, `immune`, `outbreak`, `c2blocked`, `mitm`.
- **New in 0.4**:
  - routing and MPLS: EIGRP (DUAL, feasible successors) and IS-IS, both also for IPv6; MPLS with LDP;
    MPLS L3VPN (VRFs with RD/route targets, MP-BGP VPNv4, two-label forwarding); MPLS traffic engineering
    with RSVP-TE (explicit and dynamic paths, bandwidth reservation, failover, autoroute); VRF-lite;
    secondary IPv4 addresses on router interfaces;
  - security: stateful firewall (Cisco zone-based firewall, Junos SRX security zones), 802.1X with
    RADIUS, AAA with TACACS+/RADIUS for logins;
  - services: TFTP and FTP servers (`copy running-config tftp:`), e-mail (SMTP/POP3 with a mail client on PCs),
    DHCP option 82;
  - new devices: Cisco ASA 5506-X (ASA CLI), FortiGate 60F (FortiOS CLI), Cisco WLC 2504 with lightweight
    access points, IoT sensors and actuators with an IoT server and IF … THEN rules;
  - teaching: 19 ready-made labs (new: BGP, EtherChannel, port security, site-to-site VPN, VoIP,
    IPv6/OSPFv3, an exam); classroom mode (the teacher hands out a lab over the LAN and sees every student's
    checks live); hints that explain why a check failed;
  - tools: packet analyzer with display filters and `.pcap` export for Wireshark; physical view
    (building / floor / rack, cable type and length, copper limited to 100 m); terminal syntax highlighting,
    a live hint of the next keywords and command search (`Ctrl+F`);
  - interface: update check against GitHub releases; tested on Python 3.11–3.15; the vendor gaps of 0.3 are closed
    (QoS and voice VLAN on every vendor, IPsec on every router, NAT64 for TCP/UDP).
- **New in 0.3**:
  - teaching:
    - 12 ready-made labs with automatic checks: VLAN, inter-VLAN routing, STP, OSPF, DHCP, NAT, ACL, HSRP,
      IPv6, Wi-Fi and two troubleshooting tasks;
    - teacher mode: the solution is encrypted in the file with a password; "apply the solution";
      random fault injection; HTML student report;
  - networking:
    - GRE and IPsec tunnels across the Internet cloud;
    - QoS (classes, DSCP, policing);
    - NAT64;
    - OSPFv3 with an LSA database and areas;
    - Syslog, SNMP v2c and NTP;
    - IP phones with voice VLAN, Cisco CME and RTP;
    - `interface range` in Cisco IOS;
  - interface and distribution:
    - dark theme and interface scale up to 200 %;
    - LAN collaboration on one project;
    - Windows installer.
- **New in 0.2**:
  - Internet cloud with public DNS and web sites;
  - EtherChannel/LACP;
  - HSRP and VRRP;
  - OSPFv3, RIPng and DHCPv6;
  - port security and DHCP snooping;
  - Wi-Fi (access point, laptops, WPA2);
  - undo/redo on the canvas;
  - notes and frames;
  - PNG/SVG export.
- **Canvas**:
  - drag devices from the palette;
  - cables with port selection;
  - zoom (mouse wheel) and pan (middle button);
  - port indicators: green means the link is up, red means it is down.
- **Devices**:

  | Type | Models |
  |---|---|
  | Routers | Cisco 2911, MikroTik RB4011, Juniper SRX300, Huawei AR2220 |
  | Switches (L2 and L3) | Cisco 2960-24TT, MikroTik CRS326, Juniper EX2300, Huawei S5720, Extreme X440-G2 |
  | End devices | PC and server (Windows), PC (Linux), server (Linux), IP Phone 7960 |
  | Security | Cisco ASA 5506-X, FortiGate 60F |
  | Wireless | Access point, Cisco WLC 2504 with Lightweight AP 1142, laptops (Windows, Linux) |
  | IoT | Temperature, motion and smoke sensors; smart lamp, fan and door |
  | Other | Hub, Internet (ISP cloud) |

- **Networking**:
  - L2: Ethernet, MAC learning with aging, 802.1Q VLANs (access, trunk, native VLAN, router-on-a-stick),
    STP (Cisco PVST, RSTP/MSTP elsewhere), EtherChannel/LACP;
  - addressing: ARP with proxy ARP, IPv4, IPv6 (link-local, NDP, RA/SLAAC, DHCPv6);
  - routing:
    - static (longest prefix match, recursive next hop, administrative distance, floating routes);
    - OSPFv2 (DR/BDR, multiple areas, `O IA`/`O E2`, ECMP, redistribution), OSPFv3, RIPv2/RIPng;
    - BGP-4 (eBGP/iBGP, route reflector, best-path selection), HSRP/VRRP;
    - routing on switches (SVI, Vlanif, irb);
  - security: ACLs and firewall filters, NAT (static, pool, PAT, port forwarding), NAT64, port security,
    DHCP snooping;
  - tunnels and QoS: GRE and IPsec, QoS (Cisco MQC, Huawei traffic policy);
  - services: DHCP (server, relay, APIPA), DNS, HTTP (web server and browser), Telnet and SSH between
    devices, Syslog, SNMP v2c (an agent on every device; `snmpget`/`snmpwalk`/`snmpset` on Linux), NTP;
  - IP telephony: voice VLAN, DHCP option 150, Cisco CME, SCCP, RTP marked DSCP EF;
  - ICMP: echo, unreachable, time exceeded; ping and traceroute.
- **CLI**:
  - abbreviations, `?` help, Tab completion, history, Ctrl+C/Ctrl+Z, multi-line paste;
  - the full command list of every vendor is in [docs](docs/README.md).
- **Simulation mode**:
  - step through events or play them at any speed;
  - envelopes animated on the cables, one colour per protocol;
  - event list with a protocol filter;
  - PDU details layer by layer.
- **Labs**:
  - a project file can carry a task, checks (`ping`, `noping`, `route`, `ospf`, `vlan`, `stproot`, `fhrp`,
    `wifi`, …), a hidden solution script and the student attempts;
  - `F6` checks the network;
  - **Lab → Ready-made labs** opens the built-in set.
- **Collaboration**:
  - one copy hosts a session and the others join with its address and a PIN;
  - devices, cables, configurations, notes and the lab are shared;
  - each participant simulates locally.
- **Interface**:
  - Russian or English (**View → Language**);
  - light/dark theme;
  - scale 100–200 % for projectors;
  - built-in help (`F1`).

## Installation

Download the package for your system from the GitHub release / Actions artifacts.

- **Windows 10/11**:
  - Run `NetEmu-<version>-setup.exe`.
  - The program ships with the libraries it needs. If the Microsoft Visual C++ 2015–2022 Redistributable
    is missing from the system, setup says so, downloads it from Microsoft and installs it (you can skip
    this step).
  - A portable `NetEmu-<version>-windows-x64.zip` works without installation.
- **Linux (x86_64)**:
  - Unpack `NetEmu-<version>-linux-x86_64.tar.gz` and run `./NetEmu/install.sh`. It installs the program
    for the current user, adds it to the applications menu and checks the X11/EGL libraries that Qt needs.
  - Missing libraries are listed and installed with your package manager (apt, dnf, zypper or pacman),
    after your confirmation and administrator password.
  - The same check runs every time you start `netemu.sh`.
  - Use `NETEMU_ASSUME_YES=1` for unattended installs and `NETEMU_SKIP_DEPS=1` to skip the check.
- **macOS**:
  - Unpack `NetEmu-<version>-macos.zip` and move `NetEmu.app` to Applications.
  - The app is not notarized, so on first start right-click it and choose **Open**.

## Running from source

```bash
python -m venv .venv
.venv/Scripts/pip install -e .[dev]        # Linux/macOS: .venv/bin/pip
.venv/Scripts/python -m netemu             # empty project
.venv/Scripts/python -m netemu examples/multivendor-demo.netemu
```

## Tests

```bash
python -m pytest
```

332 tests cover:
- the core (switching, VLAN, STP, routing protocols, NAT/ACL, QoS, tunnels, services, VoIP, IPv6, save/load);
- the CLI of every vendor;
- that every ready-made lab can be solved;
- teacher mode and collaboration;
- the GUI (pytest-qt, off screen with `QT_QPA_PLATFORM=offscreen`).

Other tools:
- `python tools/make_labs.py` rebuilds and re-verifies the ready-made labs;
- `python tools/screenshots.py` re-renders these screenshots;
- `python tools/gen_docs.py` regenerates the command tables in the docs.

## Building

```bash
python tools/build.py
```

The script renders the icon and the command reference, builds the program with PyInstaller and
packs it into `release/`:

| OS | Result |
|---|---|
| Windows | `NetEmu-<version>-windows-x64.zip` and `NetEmu-<version>-setup.exe` (needs [Inno Setup 6](https://jrsoftware.org/isinfo.php)) |
| Linux | `NetEmu-<version>-linux-x86_64.tar.gz` |
| macOS | `NetEmu-<version>-macos.zip` with `NetEmu.app` |

GitHub Actions (`.github/workflows/build.yml`) runs the whole test suite on Windows and Ubuntu for
every push and pull request. Tags `v*` and manual runs of the workflow build the Windows and Linux
packages and publish a release; the Linux tarball is distribution-neutral (Debian/Ubuntu, Fedora,
Arch/Omarchy, …). macOS uses the same `netemu.spec`/`build.py` but is built locally (not in CI).

## Code layout

```
netemu/core/          simulation core, no Qt
  engine.py           discrete-event engine (virtual time, ms)
  devices/            hub, switch, hosts, router, access point, IP phone, Internet cloud, model catalogue
  stack/              ARP, IPv4/ICMP, IPv6/ICMPv6, ping and traceroute
  routing/            OSPF, OSPFv3, RIP/RIPng, BGP, HSRP/VRRP
  services/           DHCP, DHCPv6, DNS, HTTP, Telnet/SSH, Syslog/SNMP/NTP
  security/           ACL, NAT, NAT64, QoS
  cli/                command-tree parser and the vendor dialects
  tunnel.py           GRE and IPsec
  lab.py              labs, checks, teacher mode, faults, reports
  collab.py           collaboration: project snapshots and sync operations
netemu/gui/           PySide6 user interface
netemu/resources/labs ready-made labs
docs/en, docs/ru      documentation (command tables generated from the CLI)
tests/                pytest + pytest-qt
```

## License

NetEmu is free software: you can redistribute it and/or modify it under the terms of the
[GNU General Public License](LICENSE) as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version. It is distributed WITHOUT ANY WARRANTY.

## Limitations

- HSRP and CME are Cisco technologies and exist on Cisco only, as on real equipment; VRRP is available everywhere.
- MPLS L3VPN and RSVP-TE are configured on Cisco; RSVP signalling is computed hop by hop, not sent as packets.
- SD-WAN, SRv6 and BFD are configured from every router, switch and firewall vendor's native CLI or the
  **SD-WAN and SRv6** panel; SRv6
  segments are computed rather than advertised by a routing protocol, SD-WAN is policy-based path selection,
  and BFD exchanges real control packets when both ends run it (falling back to a computed check otherwise).
  BFD echo mode and authentication are Cisco-CLI only and the key is compared verbatim (no real digest).
- VXLAN EVPN is a computed control plane (type-2 MAC/IP, type-3 inclusive-multicast, type-5 IP-prefix) with a
  distributed anycast gateway for inter-VNI routing, configured from the VXLAN panel — not real BGP l2vpn-evpn.
- QoS classes can police or shape (shaping buffers and re-sends with a finite buffer); shaping has a Cisco
  `shape average` CLI and a live queue gauge in the QoS panel.
- The packet analyzer serializes the simulated headers; payloads of application protocols are synthetic.
- STP is computed per switch domain without max-age timers.
- A DDoS attack is an aggregated flow (one probe packet per simulated second carries its rate); router
  performance in packets/s is not modelled.
- Malware is a training model (four families, one vulnerability); worms scan only the addresses present in the
  topology.
- In a collaboration session every participant runs their own simulation.
- Automation is a training model: jobs push real CLI commands but there is no playbook language or inventory;
  native compare/rollback commands exist for Cisco, Juniper and Huawei (Extreme and MikroTik use the panel);
  the data model is NetEmu's vendor-neutral dict, not real YANG.
- Linux builds are verified by CI; macOS is built locally (not in CI).
