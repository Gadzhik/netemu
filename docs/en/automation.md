# Network automation (NetOps)

Configuring every device by hand over the CLI is slow and error prone: a forgotten command, two "identical" routers that drift apart, no quick way back after a bad edit. The modern answer is **network automation (NetOps)**: the configuration is treated as data, changes roll out to many devices predictably, and history can be compared and rolled back. NetEmu shows the three pillars of this approach: **configuration management**, **automation jobs** and **programmatic config access (the data model)**. All of it works the same for every vendor -- Cisco, MikroTik, Juniper, Huawei, Extreme, and also ASA, FortiGate and hosts.

Open "Tools -> Automation" (`Ctrl+Shift+A`). Everything rests on a vendor-neutral view of the configuration: NetEmu can export any device's settings to a single dict (the data model) and apply it back -- diffs, rollback and programmatic access are all built on that.

## 1. Configuration management

### Checkpoints and rollback

A **checkpoint** is a snapshot of the current (running) configuration with a label and a timestamp. Keeping a history lets you return to a working state when an edit breaks something.

- **Take checkpoint** stores a snapshot in the device's archive (the last 20 are kept; the archive is saved in the project).
- **Roll back to selected** restores the configuration from the chosen checkpoint.
- Any persistent save on a device (Cisco `write memory`, Juniper `commit`, Huawei `save`, Extreme `save configuration`) automatically archives a checkpoint when the configuration changed.

### Golden configuration and drift

The **golden config** is the approved, known-good configuration of a device. Over time the running config diverges from it (manual edits, temporary changes) -- this is **configuration drift**. It must be watched: an unauthorized edit is often the root cause of an incident.

- **Set as golden** remembers the current config as the reference.
- **Check drift from golden** shows how the running config differs from the golden one.

### Config diff

"Compare running with: startup-config / golden / last checkpoint" -> "Show differences". The diff lists one change per line:

```
+ interfaces.Gi0/1.ip = 10.0.1.1     (added)
- static_routes.0 = ...              (removed)
~ hostname: R1 -> R2                 (changed)
```

The path (`interfaces.Gi0/0.ip`) is a dotted address into the data model; you can paste it straight into the "Data model" tab.

## 2. Automation jobs

A **job** is a set of CLI commands with variables, rolled out to many devices at once. It is a lightweight model of what Ansible, Nornir or Netmiko scripts do.

- **Targets** -- who to push to: comma-separated names (`R1, SW1`), the selectors `category:router`, `vendor:cisco`, or `*` (every device with a CLI).
- **Template** -- commands, one per line; variables are written as `{{name}}`.
- **Variables** -- a name -> value table; "Pull from template" fills it from the `{{...}}` tokens.
- **Dry-run (preview)** applies the job to a copy of the network and shows what *would* change on each device, **touching nothing**. This is how you check a job before rollout.
- **Apply** rolls it out for real and reports per device: `~` changed, `=` no change (idempotency), `✗` the device rejected a command.

Example (set an NTP server on every Cisco router):

```
enable
configure terminal
ntp server {{ntp}}
end
```

Targets: `vendor:cisco`, variable `ntp = 10.0.0.1`. Before applying, the job automatically checkpoints each device, so a rollback is at hand.

Jobs are saved in the project ("Save job") and survive a restart.

## 3. Programmatic access: the data model (RESTCONF/NETCONF)

Instead of the CLI, modern networks are configured programmatically: **NETCONF** edits a candidate config and applies it on `commit`, **RESTCONF** reads and writes values by resource path, and the model is described in **YANG**. NetEmu shows the idea on its vendor-neutral model.

The "Data model" tab shows the device config as a JSON tree. You can:
- **GET** -- read a value by path (`interfaces.Gi0/0.ip`, `hostname`);
- **SET + commit** -- set a value (edit the candidate) and apply it to the device.

The path is dotted (`interfaces.Gi0/0.ip`): interface names contain `/`, so a dot is the separator. A value may be entered as JSON (`"10.0.0.2"`, `true`, `["a","b"]`).

## CLI commands by vendor

Configuration management is also available from each vendor's native CLI:

| Vendor | Checkpoint / save | Compare | Roll back |
|---|---|---|---|
| Cisco IOS | `archive config`, `write memory` | `show archive config differences` | `configure replace nvram:startup-config` |
| Juniper Junos | `commit` (archives) | `show` (candidate) | `rollback <N>` (from commit history) |
| Huawei VRP | `save` | `compare configuration` | `rollback configuration` |
| Extreme EXOS | `save configuration` | -- (use the panel) | -- (use the panel) |
| MikroTik RouterOS | -- (use the panel) | -- (use the panel) | -- (use the panel) |

`show archive` on Cisco lists the checkpoints. Extreme and MikroTik have no native compare/rollback command -- for them the archive, diff and rollback are provided by the "Automation" panel (which works the same for every vendor).

## Ready-made labs

| Lab | Topic | Solution |
|---|---|---|
| 36. Configuration rollback | checkpoint and recovery after a bad edit | take a checkpoint, break it, roll back |
| 37. Drift from golden | golden config and spotting an unauthorized edit | set the golden config, find the drift, fix it |
| 38. Bulk configuration with a job | roll one setting out to every device | dry-run, then apply the job |

## Model limitations

- Automation in NetEmu is a teaching model. Jobs roll out real commands through the device CLIs, but this is not Ansible/Netmiko: there is no separate playbook language, inventory or handlers.
- The data model is NetEmu's vendor-neutral dict, not real YANG; GET/SET work by path into that dict.
- Native compare/rollback commands exist for Cisco, Juniper and Huawei; for Extreme and MikroTik the same features are available through the "Automation" panel.
- The archive keeps the last 20 checkpoints per device and is saved in the project.
