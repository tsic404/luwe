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
	install -Dm0644 packaging/systemd/luwe-audio-mic-gate.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-mic-gate.service
	install -Dm0644 packaging/sysusers.d/luwe-audio-mic-gate.conf $(DESTDIR)/usr/lib/sysusers.d/luwe-audio-mic-gate.conf
	install -Dm0644 packaging/examples/audio-mic-gate.json $(DESTDIR)/usr/share/luwe/audio-mic-gate/deployment.json.example
	install -Dm0644 packaging/examples/audio-mic-gate-grants.json $(DESTDIR)/usr/share/luwe/audio-mic-gate/grants.json.example
