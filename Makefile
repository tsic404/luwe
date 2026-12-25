.PHONY: check build test install

DESTDIR ?=

check:
	cargo fmt --check
	cargo clippy --all-targets --locked -- -D warnings

build:
	cargo build --locked --release

test:
	cargo test --locked

install: build
	install -Dm0755 target/release/luwe-audio-mic-gate $(DESTDIR)/usr/bin/luwe-audio-mic-gate
	install -Dm0755 target/release/luwe-audio-mic-gate-watch $(DESTDIR)/usr/bin/luwe-audio-mic-gate-watch
	install -Dm0755 target/release/luwe-audio-grant-authority $(DESTDIR)/usr/bin/luwe-audio-grant-authority
	install -Dm0755 target/release/luwe-audio-graph-registrar $(DESTDIR)/usr/bin/luwe-audio-graph-registrar
	install -Dm0755 target/release/luwe-audio-graph-producer $(DESTDIR)/usr/bin/luwe-audio-graph-producer
	install -Dm0755 target/release/luwe-audio-graph-change $(DESTDIR)/usr/bin/luwe-audio-graph-change
	install -Dm0644 packaging/systemd/luwe-audio-mic-gate.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-mic-gate.service
	install -Dm0644 packaging/systemd/luwe-audio-grant-authority.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-grant-authority.service
	install -Dm0644 packaging/systemd/luwe-audio-graph-registrar.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-graph-registrar.service
	install -Dm0644 packaging/systemd/luwe-audio-graph-producer.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-graph-producer.service
	install -Dm0644 packaging/systemd/luwe-audio-wireplumber.service.d/20-luwe-graph-registrar.conf $(DESTDIR)/usr/lib/systemd/system/luwe-audio-wireplumber.service.d/20-luwe-graph-registrar.conf
	install -Dm0644 packaging/systemd/luwe-audio-pipewire.service.d/20-luwe-graph-producer.conf $(DESTDIR)/usr/lib/systemd/system/luwe-audio-pipewire.service.d/20-luwe-graph-producer.conf
	install -Dm0644 packaging/sysusers.d/luwe-audio-mic-gate.conf $(DESTDIR)/usr/lib/sysusers.d/luwe-audio-mic-gate.conf
	install -Dm0644 packaging/sysusers.d/luwe-audio-grant-authority.conf $(DESTDIR)/usr/lib/sysusers.d/luwe-audio-grant-authority.conf
	install -Dm0644 packaging/sysusers.d/luwe-audio-graph-registrar.conf $(DESTDIR)/usr/lib/sysusers.d/luwe-audio-graph-registrar.conf
	install -Dm0644 packaging/examples/audio-mic-gate.json $(DESTDIR)/usr/share/luwe/audio-mic-gate/deployment.json.example
	install -Dm0644 packaging/examples/audio-grant-authority.json $(DESTDIR)/usr/share/luwe/audio-grant/authority.json.example
	install -Dm0644 packaging/examples/audio-device-grants.json $(DESTDIR)/usr/share/luwe/audio-grant/device-grants.json.example
	install -Dm0644 packaging/examples/audio-grant-catalog.json $(DESTDIR)/usr/share/luwe/audio-grant/catalog.json.example
	install -Dm0644 packaging/examples/audio-graph-registrar.json $(DESTDIR)/usr/share/luwe/audio-graph/registrar.json.example
	install -Dm0644 packaging/examples/audio-graph-producer.json $(DESTDIR)/usr/share/luwe/audio-graph/producer.json.example
	install -Dm0644 packaging/examples/audio-graph-authorization.json $(DESTDIR)/usr/share/luwe/audio-graph/authorization.json.example
	install -Dm0644 packaging/examples/audio-graph-bindings.json $(DESTDIR)/usr/share/luwe/audio-graph/bindings.json.example
	install -Dm0644 packaging/examples/audio-proven-bindings.json $(DESTDIR)/usr/share/luwe/audio-graph/proven-bindings.json.example
