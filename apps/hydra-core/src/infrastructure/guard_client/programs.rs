use super::{Channel, guard, request};
use crate::{
    infrastructure::capture_consumer::system_actor,
    modules::{filters::program, services::Control},
};
use anyhow::ensure;
use guard::guard_control_client::GuardControlClient;
use std::collections::HashMap;

type Inventory = HashMap<String, String>;

pub(super) fn diff(core: &Inventory, live: &Inventory) -> (Vec<String>, Vec<String>) {
    let ship = core
        .keys()
        .filter(|id| live.get(*id) != core.get(*id))
        .cloned()
        .collect();
    let remove = live
        .keys()
        .filter(|id| !core.contains_key(*id))
        .cloned()
        .collect();
    (ship, remove)
}

pub async fn store(
    channel: Channel,
    id: &str,
    source: &str,
    validate_only: bool,
    actor: guard::Actor,
    request_id: String,
) -> anyhow::Result<guard::PythonProgramResult> {
    Ok(GuardControlClient::new(channel)
        .store_python_program(request(guard::StorePythonProgramRequest {
            filter_id: id.into(),
            source: source.into(),
            actor: Some(actor),
            request_id,
            validate_only,
        }))
        .await?
        .into_inner())
}

pub async fn sync(
    control: &Control,
    channel: Channel,
    status: &guard::GuardStatus,
) -> anyhow::Result<()> {
    ensure!(
        !status.python_inventory_unavailable,
        "Guard program inventory unavailable"
    );
    let Ok(_lock) = control.program_lock.try_lock() else {
        return Ok(());
    };
    let core = program::inventory(control).await?;
    ensure!(
        core.is_empty() || status.python_enabled,
        "Python filters disabled on Guard"
    );
    let (ship, remove) = diff(&core, &status.python_programs);
    for filter_id in remove {
        let response = GuardControlClient::new(channel.clone())
            .remove_python_program(request(guard::RemovePythonProgramRequest {
                filter_id,
                actor: Some(system_actor()),
                request_id: uuid::Uuid::new_v4().to_string(),
            }))
            .await?
            .into_inner();
        ensure!(
            response.applied,
            "Guard program removal failed: {}",
            response.error_message
        );
    }
    for id in ship {
        let source = program::source_for_sync(control, id.clone(), core[&id].clone()).await?;
        let result = store(
            channel.clone(),
            &id,
            &source,
            false,
            system_actor(),
            uuid::Uuid::new_v4().to_string(),
        )
        .await?;
        ensure!(
            result.applied && result.sha256 == core[&id],
            "Guard program {id} not applied: {}",
            result.error_message
        );
    }
    Ok(())
}
