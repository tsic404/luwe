# LUWE

LUWE (Linux Universal Workstation Environment) is an open-source Linux desktop
environment built on [Seatloom](https://github.com/tsic404/seatloom). It targets
local, remote, and multi-seat workstations: two people can use one machine with
their own keyboard and screen, and a session can move between a local seat and
a remote connection without becoming a different session.

This repository is the project entry point. It will carry the introduction, the
installation guide and user manual, the Wiki, the release manifest, and the
integration tests for the complete desktop.

## Status

**Design stage; there is no supported release yet.** This repository carries
the release-side physical microphone gate publisher and its packaging, but
there is no release manifest, supported installer, or shipped desktop release.
The desktop behavior described in the design is a target, not a released
feature.

The authoritative design is maintained in the project design repository
(`tsic/lume-design`, private; ask a maintainer for access). Start each component
at its `01-scope.md`, then follow `design/contracts.md`,
`verification/criteria.md`, and `verification/uat.md` when you need the exact
promise or the evidence that would settle it.

## Desktop components

| Repository | Responsibility | Direct consumers |
| --- | --- | --- |
| [seatloom](https://github.com/tsic404/seatloom) | The single system compositor: seats and devices, rendering, display control, Scope access rules, trusted login and lock screen, Wayland and X11 adapters. | Session agents, the shell, portals, and graphical applications on the machine. |
| [luwe-session](https://github.com/tsic404/luwe-session) | One session agent per graphical login: registers the display endpoint for that login, prepares the application environment, and starts the shell. | The login flow that starts it; the shell it launches. |
| [luwe-shell](https://github.com/tsic404/luwe-shell) | The desktop interface: panel, launcher, workspaces, task switching, notifications, and quick settings. | The logged-in user. |
| [luwe-services](https://github.com/tsic404/luwe-services) | A consistent view of Linux network, audio, power, Bluetooth, and storage services for the shell and Settings. | [luwe-shell](https://github.com/tsic404/luwe-shell) and [luwe-settings](https://github.com/tsic404/luwe-settings). |
| [luwe-settings](https://github.com/tsic404/luwe-settings) | Personal preferences and authorized workstation-wide settings: accounts and seats, displays and input, network, sound, language, and time. | The logged-in user, from the launcher and the shell. |
| [luwe-sdk](https://github.com/tsic404/luwe-sdk) | Shared visual language and controls, plus localization and regional formatting for numbers, dates, and times. | LUWE applications and headless tools. |
| [luwe-files](https://github.com/tsic404/luwe-files) | The file manager: browse, search, copy and move, trash, and open a terminal in the current directory. | The logged-in user. |
| [luwe-terminal](https://github.com/tsic404/luwe-terminal) | A terminal emulator running command-line shells in the current user's graphical session. | The logged-in user; [luwe-files](https://github.com/tsic404/luwe-files) hands it a directory. |
| [xdg-desktop-portal-luwe](https://github.com/tsic404/xdg-desktop-portal-luwe) | The standard XDG Desktop Portal backend: file selection, screenshots, and authorized screen sharing. | Applications through the standard portal front end. |
| [luwe-remote](https://github.com/tsic404/luwe-remote) | Remote login, read-only assistance, authorized co-control, and local/remote session handoff. | Users and administrators through Settings. |

[libxserver](https://github.com/tsic404/libxserver) is an external dependency,
not a LUWE component: it is the X11 server that Seatloom's X11 adapter loads as a
shared library.

## How the pieces fit

- Seatloom owns the machine's devices, seats, displays, and access rules. It
  also hosts the trusted login and lock screen.
- A successful login starts one session agent for that login. The agent waits
  for the login's display endpoint, prepares the environment, and starts the
  shell; the shell then runs independently of the agent.
- The shell is the user's desktop interface. It reads device facts through
  `luwe-services`, opens `luwe-settings`, and starts applications such as
  `luwe-files` and `luwe-terminal`.
- Applications link `luwe-sdk` for controls and formatting. Sandboxed
  applications reach files, screenshots, and screen sharing through
  `xdg-desktop-portal-luwe`; remote access and sharing are configured in
  Settings and carried by `luwe-remote`.
- A session can move to a remote seat, or a remote user can join an existing
  desktop, without the desktop becoming a different session. Only one user
  controls a seat at a time unless both sides and the system approve otherwise.

## Working on LUWE

Each repository tracks its own issues; there is no contribution guide, release
process, or support and security policy published yet. No license has been
declared for these repositories.

## Release-side audio components

- `mic-gate/`: the managed audio device grant authority
  (`luwe-audio-grant-authority`), the physical microphone gate publisher and its
  read-only subscription observer, the managed graph binding registrar
  (`luwe-audio-graph-registrar`) and its managed backend producer
  (`luwe-audio-graph-producer`), with contract tests over real
  `SOCK_SEQPACKET` exchange, protected records, opened device nodes and gate
  endpoints.
- `docs/ops/audio-grant-authority.md`: protected grant authority records,
  catalog copy ownership, install/upgrade, withdrawals and diagnostics.
- `docs/ops/audio-graph-registrar.md`: protected `graph_bindings_path` record,
  registrar and producer identities, proven-binding input, before-change seal,
  generation rules and diagnostics.
- `docs/ops/audio-mic-gate.md`: publisher protected configuration, install and
  upgrade procedure, fail-closed behavior and evidence readback.
- `docs/ref/audio-grant-catalog.md`: the v2 grant catalog, candidate/snapshot
  exchange schemas and identity rules consumed by `luwe-audiod`.
- `docs/ref/audio-mic-gate.md`: the unchanged v1 gate `watch`/`state` delivery
  contract; its v1 grant record is historical and not accepted as proof.
