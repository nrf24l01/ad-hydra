use super::app::{Args, Command, Mode, open_farm};
use clap::Parser as _;

fn mode_of(args: &Args) -> Mode {
    match &args.command {
        Command::Serve { mode, .. } => *mode,
        _ => panic!("not serve"),
    }
}

#[test]
fn mode_defaults_to_full_and_accepts_farm() {
    let full = Args::try_parse_from(["hydra-core", "serve"]).unwrap();
    let farm = Args::try_parse_from(["hydra-core", "serve", "--mode", "farm"]).unwrap();
    assert_eq!(mode_of(&full), Mode::Full);
    assert_eq!(mode_of(&farm), Mode::Farm);
    assert!(Args::try_parse_from(["hydra-core", "serve", "--mode", "other"]).is_err());
}

/// A database that already holds traffic from full mode must open in Farm mode:
/// the Farm migrations run, Farm tables are readable and nothing is removed.
#[tokio::test]
async fn farm_mode_opens_an_existing_full_database() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("hydra-farm-open-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = crate::infrastructure::db::Database::open(dir.join("db"))
        .await
        .unwrap();
    let auth = crate::modules::auth::AuthState::new(
        db,
        crate::infrastructure::crypto::Crypto::load(&dir.join("key")).unwrap(),
    );
    // Full-mode state: the flag tables and traffic tables, opened in the order
    // full mode uses (Flags applies 0018 before Traffic creates its triggers).
    let flags = crate::modules::flags::Flags::open(auth.clone(), Default::default())
        .await
        .unwrap();
    let traffic = crate::modules::traffic::Traffic::open(auth.clone())
        .await
        .unwrap();
    drop(traffic);
    drop(flags);
    let (_farm, _flags, settings) = open_farm(
        auth.clone(),
        &crate::infrastructure::operations::Settings::default(),
        None,
        &dir,
    )
    .await
    .unwrap();
    let tables = auth
        .db
        .run(|db| {
            let mut statement = db.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
            Ok(statement
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .await
        .unwrap();
    for table in [
        "farm_targets",
        "farm_exploits",
        "farm_runs",
        "traffic_budget",
        "flag_events",
    ] {
        assert!(tables.contains(&table.to_string()), "{table} missing");
    }
    assert_eq!(settings.storage_used_bytes_for_test().await, 0);
    std::fs::remove_dir_all(dir).unwrap();
}
