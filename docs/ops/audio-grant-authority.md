# Managed audio grant authority operations

`luwe-audio-grant-authority` is the dedicated system service that owns the v2
managed audio grant catalog and the protected catalog copy at `grants_path`.
It is the audio responsibility of the `M-R1` managed device policy, runs
outside the `M-R2` audio failure group, and does not join
`luwe-audio.slice`. Its wire contract and complete JSON schemas are in
[`docs/ref/audio-grant-catalog.md`](../ref/audio-grant-catalog.md).

The authority authenticates `luwe-audiod` and `luwe-audio-mic-gate` on a
system-private Unix `SOCK_SEQPACKET` socket, verifies their live system-manager
unit instances, and verifies submitted candidates against the protected
managed device grant record. It never reads devices or firmware directly,
never writes a physical gate, and never grants media or device access.

## Installed files and identities

| Path | Purpose |
| --- | --- |
| `/usr/bin/luwe-audio-grant-authority` | Grant authority daemon. It takes no arguments and always reads `/etc/luwe/audio-grant-authority.json`. |
| `/usr/lib/systemd/system/luwe-audio-grant-authority.service` | System unit running as the dedicated non-login `luwe-audio-grant` user with `SupplementaryGroups=luwe-audiod`, `RuntimeDirectoryMode=0710`, `StateDirectory=luwe-audio-grant` and `ProtectSystem=strict`. |
| `/usr/lib/sysusers.d/luwe-audio-grant-authority.conf` | Declares the `luwe-audio-grant` system user and its `/var/lib/luwe-audio-grant` state directory. |
| `/etc/luwe/audio-grant-authority.json` | Required protected deployment configuration; `root:root` mode `0644` or equivalent without group/world write bits. |
| `/etc/luwe/audio-device-grants.json` | Required protected current managed device grant record; `root:root` mode `0644` in a root-owned non-writable directory. Only the managed device policy updates it atomically. |
| `/var/lib/luwe-audio-grant/catalog.json` | Protected v2 catalog copy at `grants_path`; owned by `luwe-audio-grant`, mode `0644` in a `luwe-audio-grant`-owned non-writable directory. The authority is its only writer and replaces the whole snapshot atomically. |
| `/run/luwe/audio-grant` | Protected exchange socket directory owned by `luwe-audio-grant:luwe-audiod`, mode `0710`. |
| `/run/luwe/audio-grant/catalog.sock` | Default system-private `SOCK_SEQPACKET` exchange socket, owner `luwe-audio-grant`, group `luwe-audiod`, mode `0660`. |

The authority account is distinct from `luwe-audiod` and `luwe-mic-gate`.
`luwe-audiod` must be a member of the `luwe-audiod` group to submit
candidates, and the gate publisher is a member of that group to read snapshots.
File permissions only protect the catalog copy; they never replace the
authenticated live exchange and current unit-instance checks.

## Build, check and install

```sh
make check
make test
make build
sudo make install
sudo systemd-sysusers /usr/lib/sysusers.d/luwe-audio-grant-authority.conf
sudo systemctl daemon-reload
```

CI runs the repository checks, contract tests over real `SOCK_SEQPACKET`
endpoints, the packaging assertions and every fixture script syntax check.

## Initial install

1. Provision the system accounts and groups: `luwe-audiod` from the audio
   deployment, `luwe-mic-gate` from the publisher deployment, then
   `luwe-audio-grant` from the authority sysusers file. Ensure
   `luwe-audio-grant` and `luwe-mic-gate` are members of the `luwe-audiod`
   group.
2. Write `/etc/luwe/audio-device-grants.json` from
   `packaging/examples/audio-device-grants.json`, replacing the placeholder
   grant, device instance, actual inputs and proven capabilities with the
   current managed device policy facts. A card with no proven capture inputs
   may have an empty `inputs` list; an empty `grants` list is valid but proves
   nothing and therefore keeps capture closed.
3. Write `/etc/luwe/audio-grant-authority.json` from
   `packaging/examples/audio-grant-authority.json`, replacing the three UIDs
   and service units with the current deployment's distinct accounts. Keep
   the file `root`-owned with no group/world write bit and no writable parent
   directory.
4. Create the catalog parent directory owned by `luwe-audio-grant` and not
   group- or world-writable (the shipped unit's `StateDirectory` does this at
   `/var/lib/luwe-audio-grant` with mode `0755`). `grants_path` must not be a
   symlink and its parent must be owned by the authority UID.
5. Start the authority and publisher through the system manager:

   ```sh
   sudo systemctl enable --now luwe-audio-grant-authority.service
   sudo systemctl enable --now luwe-audio-mic-gate.service
   ```

   The authority verifies that its own unit is active with itself as
   `MainPID`, removes any stale catalog copy at `grants_path`, and binds
   `catalog.sock` (`0660`, group `luwe-audiod`) inside the `0710` directory. If
   that proof is missing or the catalog parent is not protected, it exits
   non-zero without serving.
6. Verify readback:

   ```sh
   bash fixtures/audio-mic-gate/observe-grant-authority.sh
   bash fixtures/audio-mic-gate/observe-publisher.sh
   ```

   Confirm the authority/publisher/audiod unit instances, socket directory and
   socket ownership (`0710`/`0660`), catalog copy owner/mode/digest and that
   the catalog copy is absent or matches the live authority snapshot. Then
   start or restart `luwe-audiod` through its supervised entry; audiod
   submits a current candidate and receives the matching snapshot reply.

## Upgrade, change and failure behavior

| Change | Procedure | Observable result |
| --- | --- | --- |
| Authority binary/package upgrade | Install files and restart `luwe-audio-grant-authority.service` through the system manager. | A new `InvocationID` is the current authority instance. Old catalog evidence and exchange connections stop immediately. `luwe-audiod` must submit a current candidate again; the publisher must re-subscribe and receive the new same-version snapshot. |
| Managed device grant change (grant revocation, re-grant, unplug/replug, profile or source change) | Atomically replace `/etc/luwe/audio-device-grants.json`. | The authority withdraws the current catalog, removes the protected copy, and closes every exchange connection. Both audiod and publisher drop old catalog evidence; capture stays closed until audiod submits a current candidate against the new record. |
| Authority deployment config, socket path, group or peer identity change | Update `/etc/luwe/audio-grant-authority.json` and restart the authority. | The running authority exits non-zero on config change instead of hot-swapping; old connections are gone. Update the publisher config's `catalog` block and the gate deployment to match. |
| `grants_path` copy removed, invalid or world-writable | Restore the protected file / permissions; do not hand-edit it. | The publisher detects the mismatch with the live snapshot and closes affected gate subscriptions; the authority rewrites the copy from the current accepted snapshot on the next registration or restart. |
| Audiod restart or unit instance change | Restart through the audio failure group supervisor. | Old audiod connections close; new candidates must come from the new current unit instance. `luwe-audiod` never reuses an old snapshot, ticket, offer or fd. |
| Authority failure/unwind | Stop and disable the service, or let the system manager restart it. | No current catalog/snapshot evidence exists; affected capture endpoints are `authority_unavailable` and the gate publisher emits no evidence. This is the safe fail-closed state. |

Remote or stale copies, v1 `grants.json` records, cached snapshots and old
leases/offers/fds are never used as proof. A `grants.json` v1 file at
`grants_path` is rejected and cannot arm capture.

## Diagnostics

- `systemctl status luwe-audio-grant-authority.service` and the journal show
  catalog registrations (`revision`, `group_generation`, `graph_revision`,
  counts), catalog withdrawals, rejected candidates with request id and code,
  and closed connections with peer `pid`/`uid` and reason.
- `bash fixtures/audio-mic-gate/observe-grant-authority.sh` prints the
  protected authority config, device grants digest, catalog copy digest and
  revision fields, socket directory/socket modes and the three unit instances.
- `bash fixtures/audio-mic-gate/observe-publisher.sh` prints the publisher
  config, catalog copy digest and mapping, authority/publisher/consumer unit
  instances and gate socket modes.
- Candidate and snapshot packet schemas, validation rules, error codes and the
  full examples are in
  [`docs/ref/audio-grant-catalog.md`](../ref/audio-grant-catalog.md).
