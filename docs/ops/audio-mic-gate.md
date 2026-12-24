# Physical microphone gate publisher operations

`luwe-audio-mic-gate` is the managed release-side authority that publishes the
physical microphone gate fact over the read-only delivery v1 endpoint consumed
by `luwe-audiod`. It runs outside the audio failure group: it is not a member
of `luwe-audio.slice`, is not supervised by `luwe-audio-supervisor.service` and
never takes part in audio graph start/stop. Stopping or failing the publisher
only removes physical gate evidence, which makes `luwe-audiod` fail closed.

The wire and configuration contract is in
[`docs/ref/audio-mic-gate.md`](../ref/audio-mic-gate.md). The installation
templates are `packaging/examples/audio-mic-gate.json` and
`packaging/examples/audio-mic-gate-grants.json`.

## Installed files and identities

| Path | Purpose |
| --- | --- |
| `/usr/bin/luwe-audio-mic-gate` | Publisher daemon. It takes no arguments and always reads `/etc/luwe/audio-mic-gate.json`. |
| `/usr/bin/luwe-audio-mic-gate-watch` | Read-only subscription observer used by fixtures and troubleshooting. It is not the production consumer. |
| `/usr/lib/systemd/system/luwe-audio-mic-gate.service` | System unit running as the dedicated non-login `luwe-mic-gate` user, with `SupplementaryGroups=luwe-audiod`, `Restart=on-failure` and `ProtectSystem=strict`. |
| `/usr/lib/sysusers.d/luwe-audio-mic-gate.conf` | Declares the `luwe-mic-gate` system user. |
| `/etc/luwe/audio-mic-gate.json` | Required protected deployment configuration; `root:root` mode `0644`, or equivalent without group/world write bits. |
| `/etc/luwe/audio-mic-gate/grants.json` | Required protected current device grant record (default `grants_path`); `root:root` mode `0644` in a `root`-owned directory that is not group/world-writable. The managed device authority updates it atomically; the publisher only reads it. |
| `/run/luwe/audio-mic-gate` | Protected socket directory owned by `luwe-mic-gate:luwe-audiod` with mode `0710`: the consumer group may traverse, but not list or write, and unrelated identities cannot traverse. |
| `/run/luwe/audio-mic-gate/control.sock` | Default system-private `SOCK_SEQPACKET` endpoint created by the unit's `RuntimeDirectory`, owner `luwe-mic-gate`, group `luwe-audiod`, mode `0660`. |

`luwe-audiod` already receives its own system account and group from the audio
deployment. Ensure `luwe-mic-gate` is a member of the `luwe-audiod` group (the
shipped unit sets `SupplementaryGroups=luwe-audiod`) so the publisher can hand
the directory and socket to that group. The consumer account must also be a
member of `luwe-audiod`; the `0710` directory lets that group traverse to the
`0660` socket without allowing directory listing or writes, and unrelated
identities cannot reach the socket. The publisher never runs as root and has
no write path to any physical gate, ALSA device, audio graph, deployment
configuration or grant record.

## Build, check and install

```sh
make check
make test
make build
sudo make install
sudo systemd-sysusers /usr/lib/sysusers.d/luwe-audio-mic-gate.conf
sudo systemctl daemon-reload
```

`make check` runs `cargo fmt --check` and
`cargo clippy --all-targets --locked -- -D warnings`; `make test` runs
`cargo test --locked`; `make install` installs the binaries from
`target/release/`, the unit, the sysusers declaration and both protected-record
examples under `/usr/share/luwe/audio-mic-gate/`. CI runs the same checks,
syntax-checks every fixture script individually and runs the consumer-group
identity connectivity test (`cargo test --locked --test identity_connectivity`).

## Initial install

Follow this order on a target deployment:

1. Provision the system accounts and groups: `luwe-audiod` and its group from
   the audio deployment, then the `luwe-mic-gate` user from the sysusers file.
   Add `luwe-mic-gate` to the `luwe-audiod` group; `luwe-audiod` itself is a
   member of that group.
2. Probe the host for a readable physical microphone gate:

   ```sh
   bash fixtures/audio-mic-gate/probe-physical-gate.sh
   ```

   The probe is read-only. If it finds a hardware/firmware attribute that
   truthfully distinguishes open and blocked on this exact model, verify the
   switch covers the intended microphone inputs and wire it as a `sysfs` gate.
   If it finds none, record that fact and keep the deployment fail-closed with
   `gates: [{"kind":"none"}]` or an empty `sources` list. Do not substitute an
   ALSA mixer control, PipeWire mute state, jack-presence event, device-online
   bit or default configuration for a physical gate proof.
3. Write `/etc/luwe/audio-mic-gate.json` from
   `packaging/examples/audio-mic-gate.json`, replacing the placeholder
   `source` and `uid` values with the current deployment's source wiring and
   actual account UIDs. Keep the file owned by `root` with no group/world
   write bit and no writable parent directory. The file is required: there is
   no built-in address, unit name, mapping or freshness default.
4. Write `/etc/luwe/audio-mic-gate/grants.json` from
   `packaging/examples/audio-mic-gate-grants.json`, replacing the placeholder
   grant, source, card and endpoint references with the current managed device
   grant. The managed device/audio authority owns subsequent atomic updates for
   grant revocation, unplug/replug, profile switches and graph rebuilds; the
   publisher only reads this file. An empty `grants` array or `gates:
   [{"kind":"none"}]` keeps an unwired deployment fail-closed.
5. Install the package files and start the publisher through the system
   manager:

   ```sh
   sudo systemctl enable --now luwe-audio-mic-gate.service
   ```

   The unit's `RuntimeDirectory` creates `/run/luwe/audio-mic-gate`
   (`RuntimeDirectoryMode=0710`); the publisher re-asserts owner
   `luwe-mic-gate`, group `luwe-audiod` and mode `0710`, then binds
   `control.sock` (`0660`, group `luwe-audiod`) inside it. The publisher
   verifies that its own unit is active with itself as `MainPID`; if that proof
   is missing it exits non-zero without serving.
6. Verify the deployment and publisher instance readback:

   ```sh
   bash fixtures/audio-mic-gate/observe-publisher.sh
   ```

   Confirm the config digest, grant-record digest and current grant mapping,
   active authority unit, `InvocationID`, `MainPID` matching the publisher
   process, directory/socket owner, group and `0710`/`0660` modes, and the
   consumer instance. Then start or restart `luwe-audiod` through its normal
   supervised entry. `luwe-audiod` reads the same protected records and
   subscribes for each hardware microphone capture endpoint; it only consumes
   published state and never reads devices or firmware, never writes the
   physical gate, and exposes no user write entry.

## Upgrade and configuration changes

All upgrades keep the fail-closed rule: old evidence, tickets, offers and
descriptors are never reused across a publisher, consumer, config or device
generation change.

| Change | Procedure | Observable result |
| --- | --- | --- |
| Publisher binary or package upgrade | Install the new files and restart `luwe-audio-mic-gate.service` through the system manager. | A new systemd `InvocationID` becomes `publisher_generation`; every old subscription is closed by process exit; `luwe-audiod` re-subscribes and receives fresh packets starting at `sequence=1`. No audio group stop is required. |
| Grant revocation, source/card/endpoint generation change, unplug/replug, profile switch or graph rebuild | Atomically replace `/etc/luwe/audio-mic-gate/grants.json` (temporary file with `root:root` `0644`, then rename). The static deployment configuration may remain unchanged. | The publisher detects the grant-record change (inotify plus a re-read on every poll cycle), closes every active and pending connection immediately, and refuses old watches even when the physical gate readback remains open and the static config is unchanged. New-generation watches need a current grant entry and a fresh readback. A missing or invalid grant record keeps every connection closed. |
| Static source gate wiring, `grants_path`, `max_age_ns` or `refresh_ns` change | Write a temporary file in `/etc/luwe`, set `root` ownership and `0644`, then atomically rename it over `/etc/luwe/audio-mic-gate.json`. | The publisher detects the change (inotify, plus a 100 ms re-read fallback), validates it, closes every active and pending connection, and only accepts watches matching the new wiring. Invalid replacement config closes all connections and rejects new watches until a valid file is installed. |
| Socket path, socket group or authority unit change | Update the protected config and restart `luwe-audio-mic-gate.service`; update `luwe-audiod` to read the same new config. | The running publisher exits non-zero instead of hot-swapping the socket; the system manager restarts it with the new endpoint. Old connections are gone. |
| `luwe-audiod` restart or upgrade | Restart through the audio failure group supervisor. | The consumer `InvocationID`/`MainPID` changes; the publisher closes old connections and accepts the new consumer instance. |
| Unplug/replug, profile switch or graph rebuild | Update the protected grant record with the new card/endpoint generations and source before expecting evidence for them. Until then, watches carrying current references do not match the old grant and are closed. | Old-generation subscriptions are closed; evidence is only published after a new subscription and fresh readback for the current generation. |
| Roll back or remove the publisher | Stop and disable `luwe-audio-mic-gate.service` (or uninstall it). | Physical gate evidence is unavailable; applicable microphone capture endpoints return `authority_unavailable` and no microphone is advertised. This is the safe failed/unwired state. |
| Deployments with no readable physical gate | Complete the initial install with `gates: [{"kind":"none"}]` (matched watch with a current grant publishes `state=unknown`) or empty `sources`/`grants` (watch is closed). | `luwe-audiod` returns `authority_unavailable` for applicable endpoints and reports the hardware gate as `null` in `set_privacy_block` receipts. No `open` is ever published. |

If the publisher exits while serving, systemd restarts it (`Restart=on-failure`)
with a new `InvocationID`; consumers must re-subscribe. If the system manager
cannot report the authority or consumer instance, or if the clock is
unavailable, the publisher closes every connection rather than continuing on
stale proof.

## No readable physical microphone gate: observed deployment fact

The development build host used for this delivery exposes no readable physical microphone gate.
`bash fixtures/audio-mic-gate/probe-physical-gate.sh` was run
on 2026-12-24 and reported:

```text
host:
  kernel: Linux 7.3.6-zen1-2-zen x86_64 GNU/Linux
  sys_vendor: TSINGHUA TONGFANG COMPUTER
  product_name: E500
  bios_version: P008NJ0
  boot_id: 31970d29-5f64-48a7-acec-3d581f12a976

alsa cards:
   0 [PCH            ]: HDA-Intel - HDA Intel PCH
                        HDA Intel PCH at 0x6001020000 irq 145
   1 [HDMI           ]: HDA-Intel - HDA ATI HDMI
                        HDA ATI HDMI at 0x9fa60000 irq 144

HDA codec GPIO state:
  /proc/asound/card0/codec#0: GPIO: io=2, o=0, i=0, unsolicited=1, wake=0
  /proc/asound/card0/codec#2: GPIO: io=0, o=0, i=0, unsolicited=0, wake=0
  /proc/asound/card1/codec#0: GPIO: io=0, o=0, i=0, unsolicited=0, wake=0

microphone-mute or privacy LEDs:
  (none)

microphone, mute or switch input devices:
  input6: HDA Intel PCH Rear Mic
  input7: HDA Intel PCH Front Mic

WMI or ACPI privacy-switch and LED candidates:
  /sys/bus/acpi/devices/PNP0C14:00
  /sys/bus/acpi/devices/PNP0C14:01

readable sysfs hardware gate candidates:
  (none)

note: ALSA mixer controls, PipeWire node state, jack-presence input events,
device online state and default configuration are not physical gate proofs.
```

The HDA codec GPIO lines are disabled or unconfigured (`io=2, o=0, i=0` for
the analog codec, `io=0` for the HDMI codecs), there is no microphone-mute LED,
no `SW_MUTE_DEVICE`/privacy switch input device, and no readable hardware gate
attribute under `/sys/devices` or `/sys/bus`. The `input6`/`input7` devices are
jack-presence events and are not gate proof; ALSA/PipeWire mute is explicitly
not proof either. Therefore a deployment on this hardware must use
fail-closed wiring with `gates: [{"kind":"none"}]` or empty `sources`/`grants`:
a matched watch with a current grant publishes `state=unknown`, and
`luwe-audiod` returns `authority_unavailable` for applicable microphone capture
endpoints. This is a compliant result, not a blocker; do not fabricate open
evidence.

This observation is specific to the development host above. Every production
target must re-run the probe and record its own result before wiring a `sysfs`
gate. A production `sysfs` gate is acceptable only when the named attribute is
documented by the device/driver/firmware as the physical microphone gate state
for that model and genuinely distinguishes open from blocked.

## Diagnostics

- `systemctl status luwe-audio-mic-gate.service` and the journal show startup
  rejection, invalid config reloads, authority instance changes and closed
  subscriptions. The publisher never logs a gate value claim it could not read.
- `bash fixtures/audio-mic-gate/observe-publisher.sh` prints the protected
  config digest, `grants_path`, grant-record digest and current grant mapping,
  authority instance, directory/socket ownership and `0710`/`0660` modes, and
  consumer instance.
- The publisher journal records each published packet with its peer
  `pid`/`uid` and exact v1 packet JSON (`sequence`, `observed_at_ns`,
  `publisher_generation`, target and state), plus every close reason. This is
  the production observation path for correlating the publisher's same
  publish packet and observation time with `luwe-audiod`'s request and receipt;
  no fixture observer substitutes for the production `luwe-audiod` identity.
- `luwe-audio-mic-gate-watch` sends one v1 watch and prints each received packet
  with its receive time, enforcing `sequence`, `observed_at_ns` ordering and
  target match. It is a read-only troubleshooting and fixture observer, not the
  production subscriber.
  The production socket only admits the configured `luwe-audiod` identity; use
  the observer with a test-configured deployment or as part of the authorized
  observation procedure.
- Runtime validation for the acceptance rounds is in
  [`fixtures/audio-mic-gate/README.md`](../../fixtures/audio-mic-gate/README.md).
