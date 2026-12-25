# Observability and diagnostics

Configuring a network is not enough -- you need to **see** it: what traffic flows, how busy the interfaces are and why connectivity suddenly dropped. That is observability. NetEmu brings it together in one place: "Tools -> Observability" (`Ctrl+Shift+O`). The three tabs work for every vendor because they look at the traffic and device state, not at a particular CLI.

## Flows (NetFlow)

A **flow** is a sequence of packets that share the same key: source and destination address, protocol and ports (the 5-tuple). **NetFlow** (Cisco), **sFlow** and **IPFIX** collect such flows and export them to a collector that shows who talks to whom and how much. This is the basis for capacity planning, anomaly detection and incident investigation (a traffic spike, a data leak, a scan).

On the Flows tab:
1. Press **Start** -- collection begins (while it is off, nothing is spent).
2. Generate traffic (ping, a web request, an attack...).
3. The table lists the **top flows** (top talkers): source, destination, protocol, packet count and volume. **Clear** resets the statistics.

This shows, for example, that one address is flooding the network (DDoS) or that an infected host is exfiltrating data to an external address.

## Interfaces (telemetry)

The Interfaces tab shows the frame counters of every port in the network (sent/received) and the link state, updating live. This is simple **telemetry**: the rising counters reveal which interfaces actually carry traffic, which sit idle, and which link is down. Real networks gather the same data over **SNMP** or streaming telemetry (gNMI) and chart it (Zabbix, Prometheus, Grafana).

## Connectivity doctor

The connectivity doctor answers the most common question -- **why is there no ping**. Pick a source, enter a destination IP and press "Diagnose". NetEmu sends a real ping and, if there is no reply, walks the packet's path and names the likely cause:

- an interface is shut down or the cable is unplugged;
- no IP address or default gateway is set; the gateway is in another subnet;
- no ARP reply from the gateway (a VLAN/trunk/cable problem);
- a router has no route to the destination network;
- an access list (ACL) or firewall drops the traffic;
- the destination address is not configured on any device.

It is the same step-by-step analysis that hints at a failed lab check, but available for any source -> address pair. Handy for troubleshooting -- for example in labs 11 and 12.

## Model limitations

- The flow collector sees traffic on every cable at once (as if sampling were enabled everywhere); real networks enable NetFlow per interface. The byte volume is estimated: NetEmu frames are abstract, so each packet is counted with a nominal size.
- Telemetry is frame counters, without historical charts or thresholds.
- The doctor analyses configuration and state (addresses, interfaces, routes, ARP, ACLs) and tests reachability with a real ping; complex cases (asymmetric routing, stateful firewalls) it can only hint at.
