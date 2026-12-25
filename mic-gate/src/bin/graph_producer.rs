use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use luwe_audio_mic_gate::config::{load_protected_producer_config, DEFAULT_PRODUCER_CONFIG_PATH};
use luwe_audio_mic_gate::graph_producer::{GraphProducer, ProducerIdentity};
use luwe_audio_mic_gate::ids::{OpaqueId, OsIdGenerator};
use luwe_audio_mic_gate::instance::SystemdManager;

const GROUP_ENV: &str = "LUWE_AUDIOD_SUPERVISOR_GROUP";

fn main() -> ExitCode {
    if std::env::args_os().len() > 1 {
        eprintln!(
            "luwe-audio-graph-producer takes no arguments; it reads the protected config at {DEFAULT_PRODUCER_CONFIG_PATH}"
        );
        return ExitCode::from(2);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("luwe-audio-graph-producer: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let effective_uid = unsafe { libc::geteuid() };
    let config = load_protected_producer_config(Path::new(DEFAULT_PRODUCER_CONFIG_PATH), 0)?;
    let group_generation = OpaqueId::parse(
        std::env::var(GROUP_ENV)
            .map_err(|_| format!("{GROUP_ENV} is not set by the protected group environment"))?
            .as_str(),
    )?;
    let _ = OsIdGenerator;
    let producer = GraphProducer::start(
        Arc::new(SystemdManager::new()),
        config,
        0,
        ProducerIdentity {
            self_pid: std::process::id(),
            self_uid: effective_uid,
        },
        group_generation,
    )?;
    producer.run_until(Arc::new(AtomicBool::new(false)))?;
    Ok(())
}
