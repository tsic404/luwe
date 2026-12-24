use std::fs;
use std::path::PathBuf;

use luwe_audio_mic_gate::config::{DeploymentConfig, GateSpec, DEFAULT_GRANTS_PATH};
use luwe_audio_mic_gate::grants::GrantRecord;
use luwe_audio_mic_gate::socket::{SOCKET_DIRECTORY_MODE, SOCKET_FILE_MODE};

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root")
        .to_path_buf()
}

fn read_repository_file(relative: &str) -> String {
    fs::read_to_string(repository_root().join(relative))
        .unwrap_or_else(|error| panic!("cannot read {relative}: {error}"))
}

fn normalized_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn systemd_unit_grants_only_consumer_group_traversal_to_the_socket_directory() {
    let unit = read_repository_file("packaging/systemd/luwe-audio-mic-gate.service");
    assert!(unit.contains("ExecStart=/usr/bin/luwe-audio-mic-gate"));
    assert!(unit.contains("User=luwe-mic-gate"));
    assert!(unit.contains("Group=luwe-mic-gate"));
    assert!(unit.contains("SupplementaryGroups=luwe-audiod"));
    assert!(unit.contains("RuntimeDirectory=luwe/audio-mic-gate"));
    assert!(unit.contains("RuntimeDirectoryMode=0710"));
    assert!(!unit.contains("RuntimeDirectoryMode=0750"));
    assert!(unit.contains("ReadWritePaths=/run/luwe/audio-mic-gate"));
    assert!(unit.contains("ProtectSystem=strict"));
    assert!(unit.contains("NoNewPrivileges=yes"));
    assert!(unit.contains("RestrictAddressFamilies=AF_UNIX"));
    assert!(unit.contains("Restart=on-failure"));
    assert!(!unit.contains("Slice=luwe-audio.slice"));
    assert!(!unit.contains("luwe-audio.slice"));
}

#[test]
fn socket_modes_match_the_unit_and_keep_group_connect_without_directory_write() {
    assert_eq!(SOCKET_DIRECTORY_MODE, 0o710);
    assert_eq!(SOCKET_FILE_MODE, 0o660);
    assert_eq!(
        SOCKET_DIRECTORY_MODE & 0o022,
        0,
        "directory must not be writable"
    );
    assert_eq!(
        SOCKET_DIRECTORY_MODE & 0o001,
        0,
        "unrelated identities must not traverse"
    );
    assert_ne!(
        SOCKET_FILE_MODE & 0o060,
        0,
        "consumer group must connect to the socket"
    );
    assert_eq!(
        SOCKET_FILE_MODE & 0o007,
        0,
        "world must not have socket access"
    );
}

#[test]
fn sysusers_provision_the_dedicated_publisher_account() {
    let sysusers = read_repository_file("packaging/sysusers.d/luwe-audio-mic-gate.conf");
    assert!(sysusers
        .lines()
        .any(|line| line.starts_with("u luwe-mic-gate ")));
    assert!(!sysusers.contains("luwe-audiod"));
}

#[test]
fn ci_workflow_runs_the_repository_checks_and_each_fixture_syntax_check() {
    let workflow = read_repository_file(".github/workflows/ci.yml");
    for expected in [
        "cargo fmt --check",
        "cargo clippy --all-targets --locked -- -D warnings",
        "cargo build --locked",
        "cargo test --locked",
        "for script in fixtures/audio-mic-gate/*.sh",
        "bash -n \"$script\"",
    ] {
        assert!(
            workflow.contains(expected),
            "CI workflow is missing {expected}"
        );
    }
    assert!(
        !workflow.contains("bash -n fixtures/audio-mic-gate/*.sh"),
        "CI must parse every fixture script instead of only the first glob expansion"
    );
}

#[test]
fn makefile_installs_binaries_units_and_both_protected_record_examples() {
    let makefile = read_repository_file("Makefile");
    assert!(makefile.contains("cargo test --locked"));
    assert!(makefile.contains("cargo clippy --all-targets --locked -- -D warnings"));
    for expected in [
        "install -Dm0755 target/release/luwe-audio-mic-gate $(DESTDIR)/usr/bin/luwe-audio-mic-gate",
        "install -Dm0755 target/release/luwe-audio-mic-gate-watch $(DESTDIR)/usr/bin/luwe-audio-mic-gate-watch",
        "install -Dm0644 packaging/systemd/luwe-audio-mic-gate.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-mic-gate.service",
        "install -Dm0644 packaging/sysusers.d/luwe-audio-mic-gate.conf $(DESTDIR)/usr/lib/sysusers.d/luwe-audio-mic-gate.conf",
        "install -Dm0644 packaging/examples/audio-mic-gate.json $(DESTDIR)/usr/share/luwe/audio-mic-gate/deployment.json.example",
        "install -Dm0644 packaging/examples/audio-mic-gate-grants.json $(DESTDIR)/usr/share/luwe/audio-mic-gate/grants.json.example",
    ] {
        assert!(makefile.contains(expected), "Makefile is missing {expected}");
    }
}

#[test]
fn shipped_config_and_grant_examples_are_contract_valid_and_fail_closed() {
    let config_text = read_repository_file("packaging/examples/audio-mic-gate.json");
    let config =
        DeploymentConfig::from_json(config_text.as_bytes()).expect("deployment example validates");
    assert_eq!(config.socket.group, "luwe-audiod");
    assert_eq!(config.authority.unit, "luwe-audio-mic-gate.service");
    assert_eq!(config.consumer.unit, "luwe-audiod.service");
    assert_eq!(config.grants_path, DEFAULT_GRANTS_PATH);
    assert_eq!(DEFAULT_GRANTS_PATH, "/etc/luwe/audio-mic-gate/grants.json");
    assert!(config.max_age_ns > config.refresh_ns);
    assert!(config.refresh_ns > 0);
    assert!(config
        .sources
        .iter()
        .all(|source| source.gates == vec![GateSpec::None]));
    assert!(!config_text.contains("\"grant\":"));
    assert!(!config_text.contains("\"card\":"));

    let grants_text = read_repository_file("packaging/examples/audio-mic-gate-grants.json");
    let grants =
        GrantRecord::from_json(grants_text.as_bytes()).expect("grant record example validates");
    assert!(!grants.grants.is_empty());
    for grant in &grants.grants {
        assert!(
            config.source_gates(grant.source).is_some(),
            "example grant source must be wired in the example deployment"
        );
        assert!(!grant.endpoints.is_empty());
        assert_eq!(grant.grant.to_hex().len(), 32);
        assert_eq!(grant.source.to_hex().len(), 32);
        assert_eq!(grant.card.id.to_hex().len(), 32);
        assert_eq!(grant.card.generation.to_hex().len(), 32);
        for endpoint in &grant.endpoints {
            assert_eq!(endpoint.id.to_hex().len(), 32);
            assert_eq!(endpoint.generation.to_hex().len(), 32);
        }
    }

    for legacy in ["card-58", "pw-dev-58-5", "source-62", "pw-62-5-p1"] {
        assert!(
            !config_text.contains(legacy),
            "legacy label {legacy} in config"
        );
        assert!(
            !grants_text.contains(legacy),
            "legacy label {legacy} in grants"
        );
    }
}

#[test]
fn operations_doc_covers_protected_config_grant_reload_install_and_fail_closed_record() {
    let doc = normalized_whitespace(&read_repository_file("docs/ops/audio-mic-gate.md"));
    for expected in [
        "/etc/luwe/audio-mic-gate.json",
        "/etc/luwe/audio-mic-gate/grants.json",
        "/run/luwe/audio-mic-gate/control.sock",
        "luwe-audio-mic-gate.service",
        "grants_path",
        "0710",
        "0660",
        "luwe-audiod",
        "max_age_ns",
        "publisher_generation",
        "observed_at_ns",
        "SOCK_SEQPACKET",
        "unknown",
        "authority_unavailable",
        "no readable physical microphone gate",
        "Initial install",
        "Upgrade",
    ] {
        assert!(
            doc.contains(expected),
            "operations doc does not mention {expected}"
        );
    }
    assert!(
        !doc.contains("0750"),
        "operations doc must not describe the blocked mode"
    );
}

#[test]
fn protocol_reference_covers_v1_fields_identity_modes_and_read_only_boundary() {
    let doc = normalized_whitespace(&read_repository_file("docs/ref/audio-mic-gate.md"));
    for expected in [
        "\"v\":1",
        "\"op\":\"watch\"",
        "\"op\":\"state\"",
        "`card`",
        "`endpoint`",
        "`source`",
        "`publisher_generation`",
        "`sequence`",
        "`observed_at_ns`",
        "`state`",
        "`max_age_ns`",
        "`grants_path`",
        "CLOCK_BOOTTIME",
        "SOCK_SEQPACKET",
        "SCM_CREDENTIALS",
        "32 lowercase hex",
        "128-bit",
        "0710",
        "0660",
        "grants.json",
        "pidfd",
        "never reads devices or firmware",
        "never writes the physical gate",
        "no user write entry",
        "owned by `publisher.uid` with group `socket.group` and mode `0660`",
        "unknown",
    ] {
        assert!(
            doc.contains(expected),
            "protocol reference does not mention {expected}"
        );
    }
    for legacy in ["card-58", "pw-dev-58-5", "source-62", "pw-62-5-p1"] {
        assert!(
            !doc.contains(legacy),
            "legacy label {legacy} in protocol reference"
        );
    }
    assert!(
        !doc.contains("no group/world write access"),
        "the consumer checklist must not reject the published 0660 group-connect socket"
    );
}

#[test]
fn fixtures_distinguish_true_wiring_from_original_application_entry() {
    let readme = normalized_whitespace(&read_repository_file("fixtures/audio-mic-gate/README.md"));
    for expected in [
        "D · 真接线",
        "U · 原入口",
        "真实媒体应用",
        "显式申请",
        "同次发布",
        "恢复",
        "旧流",
        "probe-physical-gate.sh",
        "observe-publisher.sh",
        "luwe-audio-mic-gate-watch",
        "0710",
        "0660",
        "grants.json",
        "不被生产订阅",
    ] {
        assert!(
            readme.contains(expected),
            "fixtures README does not mention {expected}"
        );
    }
    for legacy in ["card-58", "pw-dev-58-5", "source-62", "pw-62-5-p1"] {
        assert!(
            !readme.contains(legacy),
            "legacy label {legacy} in fixtures README"
        );
    }
    for script in ["probe-physical-gate.sh", "observe-publisher.sh"] {
        assert!(
            repository_root()
                .join("fixtures/audio-mic-gate")
                .join(script)
                .is_file(),
            "fixture script {script} is missing"
        );
    }
    let observe = read_repository_file("fixtures/audio-mic-gate/observe-publisher.sh");
    for expected in ["grants_path", "grants", "0710", "0660"] {
        assert!(
            observe.contains(expected),
            "observe-publisher.sh does not read back {expected}"
        );
    }
}

#[test]
fn development_map_links_design_clauses_to_current_symbols_and_tests() {
    let map = read_repository_file("docs/dev/map.md");
    for expected in [
        "C-R4-P",
        "AC-R5-P",
        "TC-R5-P",
        "Subscription::begin",
        "resolve_endpoint_gates",
        "GrantRecord",
        "ProcessBinding",
        "SOCKET_DIRECTORY_MODE",
        "grant_revocation_stops_old_evidence_even_when_static_config_and_gate_stay_open",
        "consumer_process_exit_closes_subscription_and_new_instance_resubscribes",
        "non_128_bit_references_never_obtain_evidence",
        "rejected_packets_release_delivered_descriptors",
        "consumer_group_can_connect_but_unrelated_identity_and_directory_writes_are_denied",
        "ci_workflow_runs_the_repository_checks_and_each_fixture_syntax_check",
    ] {
        assert!(
            map.contains(expected),
            "implementation map lacks {expected}"
        );
    }
}

#[test]
fn root_readme_points_to_the_release_side_audio_publisher() {
    let readme = read_repository_file("README.md");
    assert!(readme.contains("mic-gate/"));
    assert!(readme.contains("docs/ops/audio-mic-gate.md"));
}
