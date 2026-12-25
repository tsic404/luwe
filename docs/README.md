# Documentation

| Reader | Start here | What you get |
| --- | --- | --- |
| Maintainer / operator of the physical microphone gate publisher | [`docs/ops/audio-mic-gate.md`](ops/audio-mic-gate.md) | Protected configuration, identities, initial install, upgrades, fail-closed behavior and the observed no-readable-gate record. |
| Maintainer / operator of the managed audio grant authority | [`docs/ops/audio-grant-authority.md`](ops/audio-grant-authority.md) | Protected records, catalog copy, identities, install/upgrade, withdrawals and diagnostics. |
| Maintainer / operator of the managed audio graph binding registrar and backend producer | [`docs/ops/audio-graph-registrar.md`](ops/audio-graph-registrar.md) | Protected `graph_bindings_path` record, registrar/producer identities, proven-binding input, before-change seal, generation rules, install/upgrade and diagnostics. |
| `luwe-audiod` implementer | [`docs/ref/audio-grant-catalog.md`](ref/audio-grant-catalog.md) | Complete v2 catalog, candidate/snapshot/error JSON schemas, exchange identity rules, Ref issuance and fail-closed behavior. |
| `luwe-audiod` gate consumer | [`docs/ref/audio-mic-gate.md`](ref/audio-mic-gate.md) | Exact v1 gate `watch`/`state` wire contract, freshness/sequence rules and loss-of-proof results; the v1 grant record is historical and rejected. |
| Contributor / reviewer | [`docs/dev/map.md`](dev/map.md) | Frozen clause to production symbol, named test and delivery entry. |
| QA / acceptance | [`fixtures/audio-mic-gate/README.md`](../fixtures/audio-mic-gate/README.md) | Runtime round table, observation scripts and observation points. |
| QA / acceptance (graph bindings) | [`fixtures/audio-graph-bindings/README.md`](../fixtures/audio-graph-bindings/README.md) | TC-R5-P managed mapping round, observation script and observation points. |
