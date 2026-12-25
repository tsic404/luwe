use std::fs;
use std::path::PathBuf;

use luwe_audio_mic_gate::catalog::{CatalogSnapshot, EndpointKind};
use luwe_audio_mic_gate::config::{
    AuthorityDeploymentConfig, DeploymentConfig, GateSpec, DEFAULT_AUTHORITY_CONFIG_PATH,
    DEFAULT_CATALOG_SOCKET_PATH, DEFAULT_CONFIG_PATH, DEFAULT_DEVICE_GRANTS_PATH,
    DEFAULT_GRANTS_PATH,
};
use luwe_audio_mic_gate::device_grants::{DeviceGrantRecord, InputCapability};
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
    assert!(unit.contains("luwe-audio-grant-authority.service"));
}

#[test]
fn grant_authority_unit_is_separate_from_the_audio_failure_group() {
    let unit = read_repository_file("packaging/systemd/luwe-audio-grant-authority.service");
    for expected in [
        "ExecStart=/usr/bin/luwe-audio-grant-authority",
        "User=luwe-audio-grant",
        "Group=luwe-audio-grant",
        "SupplementaryGroups=luwe-audiod",
        "RuntimeDirectory=luwe/audio-grant",
        "RuntimeDirectoryMode=0710",
        "StateDirectory=luwe-audio-grant",
        "StateDirectoryMode=0755",
        "ReadWritePaths=/run/luwe/audio-grant /var/lib/luwe-audio-grant",
        "ProtectSystem=strict",
        "NoNewPrivileges=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "Restart=on-failure",
    ] {
        assert!(
            unit.contains(expected),
            "authority unit is missing {expected}"
        );
    }
    assert!(!unit.contains("Slice=luwe-audio.slice"));
    assert!(!unit.contains("luwe-audio.slice"));
    assert!(!unit.contains("RuntimeDirectoryMode=0750"));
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
fn sysusers_provision_both_dedicated_accounts() {
    let publisher = read_repository_file("packaging/sysusers.d/luwe-audio-mic-gate.conf");
    assert!(publisher
        .lines()
        .any(|line| line.starts_with("u luwe-mic-gate ")));
    assert!(!publisher.contains("luwe-audiod"));
    let authority = read_repository_file("packaging/sysusers.d/luwe-audio-grant-authority.conf");
    assert!(authority
        .lines()
        .any(|line| line.starts_with("u luwe-audio-grant ")));
    assert!(authority.contains("/var/lib/luwe-audio-grant"));
    assert!(!authority.contains("luwe-audiod"));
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
fn makefile_installs_binaries_units_and_protected_record_examples() {
    let makefile = read_repository_file("Makefile");
    assert!(makefile.contains("cargo test --locked"));
    assert!(makefile.contains("cargo clippy --all-targets --locked -- -D warnings"));
    for expected in [
        "install -Dm0755 target/release/luwe-audio-mic-gate $(DESTDIR)/usr/bin/luwe-audio-mic-gate",
        "install -Dm0755 target/release/luwe-audio-mic-gate-watch $(DESTDIR)/usr/bin/luwe-audio-mic-gate-watch",
        "install -Dm0755 target/release/luwe-audio-grant-authority $(DESTDIR)/usr/bin/luwe-audio-grant-authority",
        "install -Dm0644 packaging/systemd/luwe-audio-mic-gate.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-mic-gate.service",
        "install -Dm0644 packaging/systemd/luwe-audio-grant-authority.service $(DESTDIR)/usr/lib/systemd/system/luwe-audio-grant-authority.service",
        "install -Dm0644 packaging/sysusers.d/luwe-audio-mic-gate.conf $(DESTDIR)/usr/lib/sysusers.d/luwe-audio-mic-gate.conf",
        "install -Dm0644 packaging/sysusers.d/luwe-audio-grant-authority.conf $(DESTDIR)/usr/lib/sysusers.d/luwe-audio-grant-authority.conf",
        "install -Dm0644 packaging/examples/audio-mic-gate.json $(DESTDIR)/usr/share/luwe/audio-mic-gate/deployment.json.example",
        "install -Dm0644 packaging/examples/audio-grant-authority.json $(DESTDIR)/usr/share/luwe/audio-grant/authority.json.example",
        "install -Dm0644 packaging/examples/audio-device-grants.json $(DESTDIR)/usr/share/luwe/audio-grant/device-grants.json.example",
        "install -Dm0644 packaging/examples/audio-grant-catalog.json $(DESTDIR)/usr/share/luwe/audio-grant/catalog.json.example",
    ] {
        assert!(makefile.contains(expected), "Makefile is missing {expected}");
    }
    assert!(
        !makefile.contains("audio-mic-gate-grants.json"),
        "Makefile must not install the rejected v1 grant record example"
    );
}

#[test]
fn shipped_config_and_grant_examples_are_contract_valid_and_fail_closed() {
    let config_text = read_repository_file("packaging/examples/audio-mic-gate.json");
    let config =
        DeploymentConfig::from_json(config_text.as_bytes()).expect("publisher config validates");
    assert_eq!(config.socket.group, "luwe-audiod");
    assert_eq!(config.authority.unit, "luwe-audio-mic-gate.service");
    assert_eq!(config.consumer.unit, "luwe-audiod.service");
    assert_eq!(config.catalog.socket.path, DEFAULT_CATALOG_SOCKET_PATH);
    assert_eq!(
        config.catalog.authority.unit,
        "luwe-audio-grant-authority.service"
    );
    assert_eq!(config.grants_path, DEFAULT_GRANTS_PATH);
    assert_eq!(
        DEFAULT_GRANTS_PATH,
        "/var/lib/luwe-audio-grant/catalog.json"
    );
    assert_eq!(DEFAULT_CONFIG_PATH, "/etc/luwe/audio-mic-gate.json");
    assert!(config.max_age_ns > config.refresh_ns);
    assert!(config.refresh_ns > 0);
    assert!(config
        .sources
        .iter()
        .all(|source| source.gates == vec![GateSpec::None]));
    assert!(!config_text.contains("\"grant\":"));
    assert!(!config_text.contains("\"card\":"));

    let authority_text = read_repository_file("packaging/examples/audio-grant-authority.json");
    let authority = AuthorityDeploymentConfig::from_json(authority_text.as_bytes())
        .expect("authority config validates");
    assert_eq!(authority.socket.path, DEFAULT_CATALOG_SOCKET_PATH);
    assert_eq!(authority.grants_path, DEFAULT_GRANTS_PATH);
    assert_eq!(authority.device_grants_path, DEFAULT_DEVICE_GRANTS_PATH);
    assert_eq!(
        DEFAULT_AUTHORITY_CONFIG_PATH,
        "/etc/luwe/audio-grant-authority.json"
    );
    assert_eq!(
        DEFAULT_DEVICE_GRANTS_PATH,
        "/etc/luwe/audio-device-grants.json"
    );
    assert_eq!(
        authority.authority.unit,
        "luwe-audio-grant-authority.service"
    );
    assert_ne!(authority.authority.uid, authority.audiod.uid);
    assert_ne!(authority.authority.uid, authority.publisher.uid);
    assert_ne!(authority.audiod.uid, authority.publisher.uid);

    let device_grants_text = read_repository_file("packaging/examples/audio-device-grants.json");
    let device_grants = DeviceGrantRecord::from_json(device_grants_text.as_bytes())
        .expect("device grants example validates");
    assert!(!device_grants.grants.is_empty());
    for grant in &device_grants.grants {
        for input in &grant.inputs {
            match input.capability {
                InputCapability::Microphone => assert!(!input.source.is_none()),
                InputCapability::NonMicrophoneCapture => assert!(input.source.is_none()),
            }
        }
    }

    let catalog_text = read_repository_file("packaging/examples/audio-grant-catalog.json");
    let catalog =
        CatalogSnapshot::from_json(catalog_text.as_bytes()).expect("v2 catalog example validates");
    assert!(!catalog.cards.is_empty());
    assert!(catalog
        .endpoints
        .iter()
        .any(|endpoint| endpoint.kind == EndpointKind::HardwareMicrophone));
    assert!(catalog
        .endpoints
        .iter()
        .any(|endpoint| endpoint.kind == EndpointKind::HardwareNonMicrophone));
    assert!(catalog
        .endpoints
        .iter()
        .any(|endpoint| endpoint.kind == EndpointKind::Software
            && !endpoint.upstream_microphones.is_empty()));

    assert!(
        !repository_root()
            .join("packaging/examples/audio-mic-gate-grants.json")
            .exists(),
        "the rejected v1 grant record example must not be shipped"
    );
    for legacy in ["card-58", "pw-dev-58-5", "source-62", "pw-62-5-p1"] {
        for text in [
            &config_text,
            &authority_text,
            &device_grants_text,
            &catalog_text,
        ] {
            assert!(
                !text.contains(legacy),
                "legacy label {legacy} in an example"
            );
        }
    }
}

#[test]
fn operations_doc_covers_protected_config_grant_reload_install_and_fail_closed_record() {
    let doc = normalized_whitespace(&read_repository_file("docs/ops/audio-mic-gate.md"));
    for expected in [
        "/etc/luwe/audio-mic-gate.json",
        "/var/lib/luwe-audio-grant/catalog.json",
        "/run/luwe/audio-mic-gate/control.sock",
        "/run/luwe/audio-grant/catalog.sock",
        "luwe-audio-mic-gate.service",
        "luwe-audio-grant-authority.service",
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
        "v1",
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

    let authority_doc =
        normalized_whitespace(&read_repository_file("docs/ops/audio-grant-authority.md"));
    for expected in [
        "/etc/luwe/audio-grant-authority.json",
        "/etc/luwe/audio-device-grants.json",
        "/var/lib/luwe-audio-grant/catalog.json",
        "/run/luwe/audio-grant/catalog.sock",
        "luwe-audio-grant-authority.service",
        "luwe-audio-grant",
        "luwe-audiod",
        "luwe-mic-gate",
        "grants_path",
        "0710",
        "0660",
        "SOCK_SEQPACKET",
        "Initial install",
        "Upgrade",
        "v1",
        "authority_unavailable",
    ] {
        assert!(
            authority_doc.contains(expected),
            "grant authority operations doc does not mention {expected}"
        );
    }
    assert!(!authority_doc.contains("0750"));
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
        "audio-grant-catalog.md",
        "not positive proof",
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
fn catalog_reference_defines_complete_candidate_snapshot_and_error_schemas() {
    let doc = normalized_whitespace(&read_repository_file("docs/ref/audio-grant-catalog.md"));
    for expected in [
        "\"op\": \"candidate\"",
        "\"op\": \"snapshot\"",
        "\"op\": \"subscribe\"",
        "\"op\": \"error\"",
        "group_generation",
        "graph_revision",
        "revision",
        "cards",
        "endpoints",
        "card_ref",
        "graph_card",
        "endpoint_ref",
        "graph_endpoint",
        "hardware_microphone",
        "hardware_non_microphone",
        "software",
        "upstream_microphones",
        "upstream_inputs",
        "actual_input",
        "device_instance",
        "capability",
        "microphone",
        "non_microphone_capture",
        "invalid_argument",
        "not_authorized",
        "stale_revision",
        "conflict",
        "unsupported",
        "protocol_mismatch",
        "authority_unavailable",
        "SOCK_SEQPACKET",
        "SO_PEERCRED",
        "SCM_CREDENTIALS",
        "pidfd",
        "0710",
        "0660",
        "grants_path",
        "128-bit",
        "32 lowercase hex",
        "not positive proof",
        "never accepted as a fallback",
        "no file descriptors",
        "v1",
    ] {
        assert!(
            doc.contains(expected),
            "catalog reference does not mention {expected}"
        );
    }
    for legacy in ["card-58", "pw-dev-58-5", "source-62", "pw-62-5-p1"] {
        assert!(
            !doc.contains(legacy),
            "legacy label {legacy} in catalog reference"
        );
    }
}

#[test]
fn fixtures_distinguish_true_wiring_from_original_application_entry() {
    let readme = normalized_whitespace(&read_repository_file("fixtures/audio-mic-gate/README.md"));
    for expected in [
        "D · 真接线",
        "D · v2 目录真接线",
        "U · 原入口",
        "真实媒体应用",
        "显式申请",
        "同次发布",
        "恢复",
        "旧流",
        "probe-physical-gate.sh",
        "observe-publisher.sh",
        "observe-grant-authority.sh",
        "luwe-audio-mic-gate-watch",
        "0710",
        "0660",
        "grants.json",
        "不被生产订阅",
        "目录准入",
        "kind",
        "失证",
        "candidate",
        "snapshot",
        "Missing true-wiring inputs",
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
    for script in [
        "probe-physical-gate.sh",
        "observe-publisher.sh",
        "observe-grant-authority.sh",
    ] {
        assert!(
            repository_root()
                .join("fixtures/audio-mic-gate")
                .join(script)
                .is_file(),
            "fixture script {script} is missing"
        );
    }
    let observe = read_repository_file("fixtures/audio-mic-gate/observe-publisher.sh");
    for expected in ["grants_path", "catalog", "0710", "0660"] {
        assert!(
            observe.contains(expected),
            "observe-publisher.sh does not read back {expected}"
        );
    }
    let authority_observe =
        read_repository_file("fixtures/audio-mic-gate/observe-grant-authority.sh");
    for expected in [
        "device_grants_path",
        "grants_path",
        "group_generation",
        "graph_revision",
        "revision",
        "0710",
        "0660",
    ] {
        assert!(
            authority_observe.contains(expected),
            "observe-grant-authority.sh does not read back {expected}"
        );
    }
}

#[test]
fn development_map_links_design_clauses_to_current_symbols_and_tests() {
    let map = read_repository_file("docs/dev/map.md");
    for expected in [
        "C-R4-P",
        "C-R4-P-M",
        "C-R4-P-A",
        "AC-R5-P",
        "TC-R5-P",
        "AuthorityServer",
        "AuthorityRegistry",
        "CatalogSnapshot",
        "Candidate",
        "parse_client_message",
        "write_protected_catalog",
        "resolve_endpoint_gates",
        "accepted_candidate_reply_matches_publisher_snapshot_and_unrelated_revision_keeps_subscriptions",
        "candidate_counterexamples_are_rejected_and_never_register_evidence",
        "device_grants_change_withdraws_catalog_and_requires_a_current_candidate",
        "grant_authority_instance_change_stops_authority_and_invalidates_publisher_catalog",
        "rejected_packets_release_delivered_descriptors",
        "consumer_group_can_connect_but_unrelated_identity_and_directory_writes_are_denied",
        "ci_workflow_runs_the_repository_checks_and_each_fixture_syntax_check",
    ] {
        assert!(map.contains(expected), "implementation map lacks {expected}");
    }
}

#[test]
fn root_readme_points_to_the_release_side_audio_components() {
    let readme = read_repository_file("README.md");
    for expected in [
        "mic-gate/",
        "docs/ops/audio-mic-gate.md",
        "docs/ops/audio-grant-authority.md",
        "docs/ref/audio-grant-catalog.md",
    ] {
        assert!(readme.contains(expected), "root README lacks {expected}");
    }
}
