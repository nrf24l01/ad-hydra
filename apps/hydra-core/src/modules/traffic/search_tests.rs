//! Contract tests for bounded, resumable retained-stream search (`Traffic::search`).
//!
//! These tests intentionally use only the frozen search interface from the streams
//! design (SearchQuery/SearchScope/SearchPage/SearchCursor) plus the real ingest and
//! raw SQLite backing rows. They never touch an FTS table or a projection column.
use super::*;
use super::{SearchCursor, SearchMode, SearchPage, SearchQuery, SearchScope};
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::auth::AuthState,
};
use hydra_wire::v1::{self as proto, event::Payload};
use std::collections::HashMap;

async fn setup_with_pattern(pattern: Option<&str>) -> (Traffic, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-search-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let traffic = Traffic::open(AuthState::new(db, crypto))
        .await
        .unwrap()
        .with_highlight_pattern(pattern.map(str::to_owned));
    (traffic, path)
}

async fn setup() -> (Traffic, std::path::PathBuf) {
    setup_with_pattern(None).await
}

fn flow_opened(
    event_id: &str,
    flow: &str,
    service: &str,
    seconds: i64,
    upstream: &str,
) -> proto::Event {
    proto::Event {
        event_id: event_id.into(),
        flow_id: flow.into(),
        service_id: service.into(),
        occurred_at: {
            let mut t = proto::Event::default().occurred_at.unwrap_or_default();
            t.seconds = seconds;
            Some(t)
        },
        payload: Some(Payload::FlowOpened(proto::FlowOpened {
            transport: 1,
            upstream: Some(proto::Endpoint {
                ip: upstream.into(),
                port: 443,
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn message(event_id: &str, flow: &str, service: &str, seconds: i64, text: &str) -> proto::Event {
    proto::Event {
        event_id: event_id.into(),
        flow_id: flow.into(),
        service_id: service.into(),
        occurred_at: {
            let mut t = proto::Event::default().occurred_at.unwrap_or_default();
            t.seconds = seconds;
            Some(t)
        },
        payload: Some(Payload::Message(proto::ParsedMessage {
            message_id: event_id.into(),
            protocol_id: "utf8".into(),
            message_type: "request".into(),
            direction: 1,
            fields: Some(proto::FieldObject {
                fields: HashMap::from([(
                    "body".into(),
                    proto::FieldValue {
                        value: Some(proto::field_value::Value::StringValue(text.into())),
                    },
                )]),
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
}

async fn ingest(t: &Traffic, events: Vec<proto::Event>) {
    assert!(events.len() <= 256);
    let accepted = t
        .ingest(proto::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap()
        .accepted;
    assert!(accepted > 0);
}

fn query(q: &str) -> SearchQuery {
    SearchQuery {
        q: q.into(),
        mode: SearchMode::default(),
        scope: SearchScope::Both,
        service_id: None,
        since_ms: None,
        until_ms: None,
        has_flag: None,
        after: None,
        limit: Some(50),
        flow_id: None,
    }
}

fn ids(page: &SearchPage) -> Vec<String> {
    page.items
        .iter()
        .filter_map(|v| v["message_id"].as_str().or_else(|| v["flow_id"].as_str()))
        .map(str::to_owned)
        .collect()
}

fn cursor(page: &SearchPage) -> SearchCursor {
    page.next_cursor
        .as_deref()
        .and_then(SearchCursor::parse)
        .expect("opaque cursor parses into SearchCursor")
}

#[tokio::test]
async fn global_search_finds_old_flow_beyond_first_page_and_another_service() {
    let (t, path) = setup().await;
    // 150 flows: the first page is capped at 100 newest, so flow0 is outside it.
    for chunk in 0..3 {
        let mut events = Vec::new();
        for i in chunk * 50..(chunk + 1) * 50 {
            events.push(flow_opened(
                &format!("f{i}-open"),
                &format!("flow{i}"),
                "svc-a",
                100 + i,
                "upstream.example",
            ));
        }
        ingest(&t, events).await;
    }
    ingest(
        &t,
        vec![message(
            "m-old",
            "flow0",
            "svc-other",
            1,
            "OLD_NEEDLE_IN_RETENTION",
        )],
    )
    .await;

    let page = t
        .flows(Query {
            newest_first: Some(true),
            limit: Some(100),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.items.len(), 100);
    assert!(page.items.iter().all(|v| v["flow_id"] != "flow0"));

    let found = t.search(query("OLD_NEEDLE_IN_RETENTION")).await.unwrap();
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0]["flow_id"], "flow0");
    assert_eq!(found.items[0]["service_id"], "svc-other");
    assert!(!found.coverage.decoded_only);
    assert!(found.coverage.raw_history_searched);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn full_text_beyond_4096_bytes_is_searched_not_a_prefix() {
    let (t, path) = setup().await;
    let mut text = "A".repeat(5000);
    text.push_str("LATE_FIELD_NEEDLE_9");
    ingest(&t, vec![message("m-late", "flow-late", "svc", 10, &text)]).await;

    let page = t.search(query("LATE_FIELD_NEEDLE_9")).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0]["message_id"], "m-late");

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn full_text_beyond_the_display_cap_is_still_searched() {
    // Design §5.1: matching sees the full retained decoded row (up to the 65 536-byte
    // CHECK), not a display projection. `text::MAX_DISPLAY_CHARS` is a display bound;
    // if search reuses it, this needle beyond that bound is lost.
    let (t, path) = setup().await;
    let mut text = "A".repeat(20_000);
    text.push_str("BEYOND_DISPLAY_CAP_NEEDLE");
    ingest(&t, vec![message("m-deep", "flow-deep", "svc", 11, &text)]).await;

    let page = t.search(query("BEYOND_DISPLAY_CAP_NEEDLE")).await.unwrap();
    assert_eq!(ids(&page), vec!["m-deep"]);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn matching_is_literal_case_insensitive_never_user_regex() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![
            message("m-path", "flow-p", "svc", 1, r"C:\x\invalid-regex-escape"),
            message("m-dot", "flow-d", "svc", 2, "axb"),
            message("m-case", "flow-c", "svc", 3, "MixedCaseFLAG{abc}"),
        ],
    )
    .await;

    // A backslash query must be accepted as literal text, not compiled as a regex.
    let backslash = t.search(query(r"C:\x")).await.unwrap();
    assert_eq!(ids(&backslash), vec!["m-path"]);
    // `.` is literal: `a.b` must not match `axb`.
    assert!(t.search(query("a.b")).await.unwrap().items.is_empty());
    // Case-insensitive literal substring.
    let case = t.search(query("mixedcaseflag{abc}")).await.unwrap();
    assert_eq!(ids(&case), vec!["m-case"]);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn control_bytes_and_out_of_range_queries_are_rejected() {
    let (t, path) = setup().await;
    for invalid in ["fl\u{0}ag", "flag\u{1}", "a"] {
        assert!(t.search(query(invalid)).await.is_err(), "query {invalid:?}");
    }
    assert!(t.search(query(&"x".repeat(257))).await.is_err());

    let mut over = query("flag");
    over.limit = Some(0);
    assert!(t.search(over).await.is_err());
    let mut over = query("flag");
    over.limit = Some(51);
    assert!(t.search(over).await.is_err());

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn history_chunks_do_not_walk_the_archive_to_return_one_page() {
    let (t, path) = setup().await;
    t.auth
        .db
        .run(|db| {
            for table in ["traffic_messages_zstd", "traffic_flows_zstd"] {
                let extra = if table == "traffic_messages_zstd" {
                    "flow_id"
                } else {
                    "client_ip"
                };
                db.execute_batch(&format!(
                    "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<3000)
                 INSERT INTO {table}(id,service_id,occurred_ms,data,{extra})
                 SELECT i,'svc',i,hydra_zstd('{{}}'),'test' FROM n"
                ))?;
            }
            let after = SearchCursor {
                kind: SearchKind::Message,
                seq: 500,
                occurred_ms: 500,
            };
            for scope in [SearchScope::Messages, SearchScope::Flows, SearchScope::Both] {
                for (cursor, service) in [
                    (None, None),
                    (Some(after), None),
                    (None, Some("svc".into())),
                    (Some(after), Some("svc".into())),
                ] {
                    let (sql, args) =
                        search::chunk_sql(scope, cursor, service, None, None, None, None);
                    let mut stmt = db.prepare(&sql)?;
                    let rows = stmt
                        .query_map(rusqlite::params_from_iter(args), |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(2)?))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    let first = if cursor.is_some() { 499 } else { 3000 };
                    assert_eq!(rows[0].1, first);
                    if scope == SearchScope::Both {
                        assert_eq!(
                            &rows[..2],
                            &[("flow".into(), first), ("message".into(), first)]
                        );
                    }
                    let steps = stmt.get_status(rusqlite::StatementStatus::FullscanStep);
                    assert!(
                        steps <= 2 * rows.len() as i32,
                        "{scope:?} {cursor:?}: {steps} steps"
                    );
                    // A scan of an entire service index is not counted as a
                    // full table scan. Bound the total VM work for a chunk too.
                    let work = stmt.get_status(rusqlite::StatementStatus::VmStep);
                    assert!(
                        work < 200 * rows.len() as i32,
                        "{scope:?} {cursor:?}: {work} VM steps"
                    );
                }
            }
            Ok(())
        })
        .await
        .unwrap();
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn cap_returns_zero_hit_page_with_cursor_at_last_scanned_row() {
    let (t, path) = setup().await;
    // 5100 rows exceed the 5000-row per-request cap. The only match is the oldest
    // row, so the first bounded unit must finish with zero hits but a cursor.
    for chunk in 0..20 {
        let mut events = Vec::new();
        for i in chunk * 255..(chunk + 1) * 255 {
            let text = if i == 0 {
                "NEEDLE_AT_OLDEST_ROW".to_string()
            } else {
                format!("unrelated row {i}")
            };
            events.push(message(
                &format!("cap-{i}"),
                &format!("cap-flow-{i}"),
                "svc",
                1000 + i as i64,
                &text,
            ));
        }
        ingest(&t, events).await;
    }

    let mut page = t
        .search(SearchQuery {
            limit: Some(1),
            ..query("NEEDLE_AT_OLDEST_ROW")
        })
        .await
        .unwrap();
    assert!(
        page.items.is_empty(),
        "first unit must stop before the oldest row"
    );
    assert!(page.coverage.truncated, "row cap must be reported");
    assert!(
        page.coverage.continuation,
        "continuation must be advertised"
    );
    assert!(
        page.next_cursor.is_some(),
        "cursor is the last scanned row, not the last hit"
    );

    // Follow the cursor a bounded number of times until the match is reached.
    let mut found = false;
    for _ in 0..6 {
        let after = cursor(&page);
        page = t
            .search(SearchQuery {
                limit: Some(1),
                after: Some(after),
                ..query("NEEDLE_AT_OLDEST_ROW")
            })
            .await
            .unwrap();
        if !page.items.is_empty() {
            assert_eq!(page.items[0]["message_id"], "cap-0");
            found = true;
            break;
        }
        if page.next_cursor.is_none() {
            break;
        }
    }
    assert!(found, "cursor continuation must reach the retained match");

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn cursor_pagination_is_stable_when_newer_rows_arrive() {
    let (t, path) = setup().await;
    for i in 1..=3 {
        ingest(
            &t,
            vec![message(
                &format!("page-{i}"),
                &format!("flow-{i}"),
                "svc",
                10 * i,
                &format!("PAG_NEEDLE_{i}"),
            )],
        )
        .await;
    }
    let first = t
        .search(SearchQuery {
            limit: Some(2),
            ..query("PAG_NEEDLE_")
        })
        .await
        .unwrap();
    assert_eq!(ids(&first), vec!["page-3", "page-2"]);

    // A newer row must not duplicate or skip the older page.
    ingest(
        &t,
        vec![message("page-4", "flow-4", "svc", 40, "PAG_NEEDLE_4")],
    )
    .await;
    let second = t
        .search(SearchQuery {
            limit: Some(2),
            after: Some(cursor(&first)),
            ..query("PAG_NEEDLE_")
        })
        .await
        .unwrap();
    assert_eq!(ids(&second), vec!["page-1"]);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn scope_selects_messages_flows_or_both() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![
            flow_opened("f-open", "flow-s", "svc", 1, "SCOPEFLOWNEEDLE.example"),
            message("m-msg", "flow-s", "svc", 2, "SCOPEMSGNEEDLE"),
        ],
    )
    .await;

    let messages = t
        .search(SearchQuery {
            scope: SearchScope::Messages,
            ..query("SCOPENEEDLE")
        })
        .await;
    // Neither row contains the combined token; this guards against accidental matching.
    assert!(messages.unwrap().items.is_empty());

    let flows = t
        .search(SearchQuery {
            scope: SearchScope::Flows,
            ..query("SCOPEFLOWNEEDLE")
        })
        .await
        .unwrap();
    assert_eq!(flows.items.len(), 1);
    assert_eq!(flows.items[0]["kind"], "flow");
    assert_eq!(flows.items[0]["flow_id"], "flow-s");

    let only_messages = t
        .search(SearchQuery {
            scope: SearchScope::Messages,
            ..query("SCOPEFLOWNEEDLE")
        })
        .await
        .unwrap();
    assert!(only_messages.items.is_empty());

    let both = t
        .search(SearchQuery {
            scope: SearchScope::Both,
            ..query("SCOPEFLOWNEEDLE")
        })
        .await
        .unwrap();
    assert_eq!(both.items.len(), 1);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn undecodable_backing_row_is_counted_and_does_not_abort_the_query() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![message(
            "m-good",
            "flow-good",
            "svc",
            5,
            "STILL_FINDABLE_NEEDLE",
        )],
    )
    .await;
    // A compressed row that cannot be decoded must be skipped, never fail the request.
    // The payload is produced by the real compression API so it is a valid, bounded
    // zstd frame; only its decoded bytes are invalid UTF-8, which the per-row reader
    // rejects. The backing table's expression index evaluates `hydra_text(data)` on
    // write, so it is dropped in this throwaway test DB to persist the corrupt row
    // without going through the validating view write path.
    let corrupt =
        hydra_compression::encode(&[0xff, 0xfe, 0xfd, 0xff, 0xfe]).expect("encode corrupt payload");
    t.auth
        .db
        .run(move |db| {
            // The corrupt row must survive insertion: drop the expression
            // index that would decode the blob on insert, and restore it —
            // the query path handles undecodable rows by counting.
            db.execute_batch("DROP INDEX traffic_message_direction")?;
            db.execute(
                "INSERT INTO traffic_messages_zstd(id,flow_id,service_id,occurred_ms,data) VALUES(?1,?2,?3,?4,?5)",
                rusqlite::params!["m-bad", "flow-bad", "svc", 6i64, corrupt],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let page = t.search(query("STILL_FINDABLE_NEEDLE")).await.unwrap();
    assert_eq!(ids(&page), vec!["m-good"]);
    assert!(
        page.coverage.undecodable >= 1,
        "undecodable rows are counted, not fatal"
    );

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn retention_deleted_rows_are_no_longer_searchable() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![message(
            "m-retained",
            "flow-r",
            "svc",
            7,
            "RETENTION_NEEDLE",
        )],
    )
    .await;
    assert_eq!(
        t.search(query("RETENTION_NEEDLE"))
            .await
            .unwrap()
            .items
            .len(),
        1
    );

    t.auth
        .db
        .run(move |db| {
            db.execute(
                "DELETE FROM traffic_messages_zstd WHERE id=?1",
                ["m-retained"],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    assert!(
        t.search(query("RETENTION_NEEDLE"))
            .await
            .unwrap()
            .items
            .is_empty()
    );

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn flag_spans_are_utf16_over_the_snippet_and_never_change_finding_truth() {
    let pattern = r"FLAG\{[a-z]+\}";
    let (t, path) = setup_with_pattern(Some(pattern)).await;
    assert_eq!(t.flag_pattern().as_deref(), Some(pattern));
    // An astral character before the flag makes UTF-16 offsets differ from bytes.
    ingest(
        &t,
        vec![message("m-emoji", "flow-e", "svc", 8, "😀FLAG{abc}<b>&")],
    )
    .await;
    // Canonical finding for a flow whose text does not match any highlight pattern.
    ingest(
        &t,
        vec![message(
            "m-flagged",
            "flow-flagged",
            "svc",
            9,
            "plain text with no pattern",
        )],
    )
    .await;
    t.auth
        .db
        .run(move |db| {
            // Migration 0018 (nullable flag_id) is applied by Flags::open, which this
            // Traffic-only harness does not run, so reference a real flags row instead
            // of a defensive NULL.
            db.execute(
                "INSERT INTO flags(id,digest,category,value,initiated_by,created_at) VALUES(?1,?2,'captured',?3,'test',0)",
                rusqlite::params!["flag-1", "digest-flag-1", "FLAG{abc}"],
            )?;
            db.execute(
                "INSERT INTO flag_events(event_id,flag_id,flow_id,service_id) VALUES(?1,?2,?3,?4)",
                rusqlite::params!["flag-evt-1", "flag-1", "flow-flagged", "svc"],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let page = t.search(query("FLAG{abc}")).await.unwrap();
    let item = page
        .items
        .iter()
        .find(|v| v["message_id"] == "m-emoji")
        .expect("emoji row found");
    let snippet = item["snippet"].as_str().expect("snippet is text");
    assert!(
        snippet.contains("FLAG{abc}"),
        "snippet is raw text, got {snippet:?}"
    );
    assert!(
        !snippet.contains("<mark"),
        "server never returns rendered HTML"
    );
    assert!(
        !snippet.contains("&lt;"),
        "server does not HTML-escape the snippet"
    );

    let utf16_len = snippet.encode_utf16().count();
    let spans = item["flag_spans"].as_array().cloned().unwrap_or_default();
    assert!(
        !spans.is_empty(),
        "configured pattern must highlight the flag"
    );
    assert!(spans.len() <= 64);
    let mut last_end = 0;
    for span in &spans {
        let start = span[0].as_u64().unwrap() as usize;
        let end = span[1].as_u64().unwrap() as usize;
        assert!(
            start < end && end <= utf16_len,
            "span within UTF-16 snippet"
        );
        assert!(start >= last_end, "spans sorted and non-overlapping");
        last_end = end;
        // Both offsets must be valid UTF-16 boundaries, never splitting a surrogate pair.
        let units: Vec<u16> = snippet.encode_utf16().collect();
        assert!(
            char::decode_utf16(units[..start].iter().copied()).all(|c| c.is_ok()),
            "span start is a UTF-16 boundary"
        );
        assert!(
            char::decode_utf16(units[..end].iter().copied()).all(|c| c.is_ok()),
            "span end is a UTF-16 boundary"
        );
    }
    let units: Vec<u16> = snippet.encode_utf16().collect();
    let start = spans[0][0].as_u64().unwrap() as usize;
    let end = spans[0][1].as_u64().unwrap() as usize;
    let hit = String::from_utf16(&units[start..end]).unwrap();
    assert_eq!(hit, "FLAG{abc}");

    // Task 14: a highlight match MARKS the stream (display and retention
    // only) — has_flag becomes true — but it still never creates a finding
    // and never submits anything.
    assert!(
        item["has_flag"].as_bool().unwrap(),
        "a highlight match marks the stream"
    );
    let (findings, submissions): (i64, i64) = t
        .auth
        .db
        .run(move |db| {
            Ok((
                db.query_row(
                    "SELECT count(*) FROM flag_events WHERE flow_id='flow-e'",
                    [],
                    |r| r.get(0),
                )?,
                db.query_row("SELECT count(*) FROM submissions", [], |r| r.get(0))?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(findings, 0, "a highlight match never creates a finding");
    assert_eq!(submissions, 0, "a mark never submits anything");
    // The canonical finding survives even with no highlight match.
    let flagged = t
        .search(SearchQuery {
            has_flag: Some(true),
            ..query("plain text")
        })
        .await
        .unwrap();
    assert_eq!(ids(&flagged), vec!["m-flagged"]);
    assert!(flagged.items[0]["has_flag"].as_bool().unwrap());

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn configured_highlight_pattern_is_not_the_default_flag_shape() {
    // A deliberately non-default pattern: the default `flag{...}` text must not be
    // highlighted, and the configured custom token must be.
    let pattern = r"CUSTOM_[0-9]+";
    let (t, path) = setup_with_pattern(Some(pattern)).await;
    assert_eq!(t.flag_pattern().as_deref(), Some(pattern));
    ingest(
        &t,
        vec![
            message("m-custom", "flow-c", "svc", 1, "prefix CUSTOM_42 suffix"),
            message(
                "m-default",
                "flow-d",
                "svc",
                2,
                "looks like flag{decoy} but is not",
            ),
        ],
    )
    .await;

    let custom = t.search(query("CUSTOM_42")).await.unwrap();
    assert_eq!(ids(&custom), vec!["m-custom"]);
    let spans = custom.items[0]["flag_spans"].as_array().cloned().unwrap();
    let snippet = custom.items[0]["snippet"].as_str().unwrap();
    let units: Vec<u16> = snippet.encode_utf16().collect();
    let hit = String::from_utf16(
        &units[spans[0][0].as_u64().unwrap() as usize..spans[0][1].as_u64().unwrap() as usize],
    )
    .unwrap();
    assert_eq!(hit, "CUSTOM_42");

    let default_shape = t.search(query("flag{decoy}")).await.unwrap();
    assert_eq!(ids(&default_shape), vec!["m-default"]);
    assert!(
        default_shape.items[0]["flag_spans"]
            .as_array()
            .unwrap()
            .is_empty(),
        "default flag shape is not the configured highlight pattern"
    );

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn search_uses_no_fts_table_or_projection() {
    let (t, path) = setup().await;
    let fts: i64 = t
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND (name LIKE '%fts%' OR name LIKE '%search%')",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(fts, 0, "search must scan zstd backing rows directly");

    let page = t.search(query("anything")).await.unwrap();
    assert!(!page.coverage.decoded_only);
    assert!(page.coverage.raw_history_searched);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

// --- Task 13: search modes (text | regex | hex) ---

fn capture_bytes(event_id: &str, flow: &str, seconds: i64, bytes: &[u8]) -> proto::Event {
    let mut message = super::ingest::tests::capture_message(flow, 4, 1);
    message.message_id = event_id.into();
    message.message_type = "tcp_segment".into();
    message.protocol_id = "raw".into();
    message.prefix_len = bytes.len() as u64;
    message.generation = bytes.len() as u64;
    message.body_ref.as_mut().unwrap().prefix_len = bytes.len() as u64;
    message.body_ref.as_mut().unwrap().generation = bytes.len() as u64;
    message.body_ref.as_mut().unwrap().message_id = event_id.into();
    message.durable_prefix = Some(bytes.len() as u64);
    message.parsed_through = Some(bytes.len() as u64);
    message.preview = bytes.to_vec();
    proto::Event {
        event_id: event_id.into(),
        flow_id: flow.into(),
        service_id: "svc".into(),
        occurred_at: {
            let mut t = proto::Event::default().occurred_at.unwrap_or_default();
            t.seconds = seconds;
            Some(t)
        },
        payload: Some(Payload::Capture(message)),
        ..Default::default()
    }
}

fn mode(q: &str, mode: SearchMode) -> SearchQuery {
    SearchQuery { mode, ..query(q) }
}

/// Absent mode is the historical literal, case-insensitive text behavior.
#[tokio::test]
async fn search_mode_defaults_to_literal_text() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![
            message("m-axb", "flow-a", "svc", 1, "axb"),
            message("m-case", "flow-b", "svc", 2, "MixedCaseNEEDLE"),
        ],
    )
    .await;

    assert_eq!(SearchMode::default(), SearchMode::Text);
    // Literal: `.` never matches `x`; case-insensitivity preserved.
    assert!(
        t.search(mode("a.b", SearchMode::Text))
            .await
            .unwrap()
            .items
            .is_empty()
    );
    let case = t
        .search(mode("mixedcaseneedle", SearchMode::Text))
        .await
        .unwrap();
    assert_eq!(ids(&case), vec!["m-case"]);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

/// Regex mode compiles the user pattern with bounded resources; invalid or
/// over-budget patterns are rejected with a clear error, never treated as text.
#[tokio::test]
async fn regex_mode_matches_user_pattern_and_rejects_invalid() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![
            message("m-axb", "flow-a", "svc", 1, "axb"),
            message("m-num", "flow-n", "svc", 2, "NEEDLE_7"),
        ],
    )
    .await;

    let dot = t.search(mode("a.b", SearchMode::Regex)).await.unwrap();
    assert_eq!(ids(&dot), vec!["m-axb"]);
    let class = t
        .search(mode("NEEDLE_[0-9]+", SearchMode::Regex))
        .await
        .unwrap();
    assert_eq!(ids(&class), vec!["m-num"]);
    // Regex matching is case-sensitive; case handling is the pattern's job.
    assert!(
        t.search(mode("needle", SearchMode::Regex))
            .await
            .unwrap()
            .items
            .is_empty()
    );

    for invalid in ["(", "a{2,1}", r"\1(b)"] {
        let error = t
            .search(mode(invalid, SearchMode::Regex))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("regex"),
            "invalid pattern {invalid:?} must say why: {error}"
        );
    }
    let error = t
        .search(mode(&"x".repeat(257), SearchMode::Regex))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("regex"));

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

/// Hex mode matches strict hex pairs against the retained ORIGINAL bytes of a
/// row, never the lossy text projection, and never joins across rows.
#[tokio::test]
async fn hex_mode_matches_contiguous_original_bytes_and_rejects_malformed() {
    let (t, path) = setup().await;
    // Binary payload that is not valid UTF-8 and contains a NUL byte.
    ingest(
        &t,
        vec![
            capture_bytes("c-bin", "flow-bin", 1, &[0x00, 0xff, 0x1a]),
            capture_bytes("c-utf8bad", "flow-bad", 2, &[0xc3, 0x28]),
            message("m-text", "flow-t", "svc", 3, "plain text NEEDLE"),
        ],
    )
    .await;

    for spelling in ["00 ff 1a", "00ff1a"] {
        let page = t.search(mode(spelling, SearchMode::Hex)).await.unwrap();
        assert_eq!(ids(&page), vec!["c-bin"], "spelling {spelling:?}");
        let item = &page.items[0];
        // Snippet is hex pairs, not the lossy text dump.
        let snippet = item["snippet"].as_str().unwrap();
        assert!(snippet.contains("00 ff 1a"), "hex snippet, got {snippet:?}");
    }
    // The lossy preview text is never the hex haystack: searching the hex-dump
    // style text of the bytes finds nothing.
    let lossy = t.search(mode("00 ff 1a", SearchMode::Text)).await.unwrap();
    assert!(
        lossy.items.is_empty(),
        "hex mode must not match the lossy text dump"
    );
    let bad = t.search(mode("c3 28", SearchMode::Hex)).await.unwrap();
    assert_eq!(ids(&bad), vec!["c-utf8bad"]);
    // Text needle still finds the text row; hex needle does not match across rows.
    let text = t.search(mode("NEEDLE", SearchMode::Text)).await.unwrap();
    assert_eq!(ids(&text), vec!["m-text"]);
    let none = t.search(mode("1a ff", SearchMode::Hex)).await.unwrap();
    assert!(
        none.items.is_empty(),
        "hex order is byte order, never reversed across rows"
    );

    // Strict syntax: odd digit counts and foreign characters are rejected.
    for invalid in ["0", "0f f", "00  ff", "0g", "00 ff 1a extra", "00-ff"] {
        let error = t.search(mode(invalid, SearchMode::Hex)).await.unwrap_err();
        assert!(
            error.to_string().contains("hex"),
            "invalid hex {invalid:?} must say why: {error}"
        );
    }

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

/// Rows whose original bytes were never retained (older rows, or rows whose
/// preview was dropped by the row cap) are counted as unavailable and are
/// NEVER reported as a definitive non-match.
#[tokio::test]
async fn hex_mode_counts_rows_without_retained_bytes_as_unavailable() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![capture_bytes("c-new", "flow-new", 1, &[0x00, 0xff])],
    )
    .await;
    // An old-format row: valid JSON, valid UTF-8, but no retained raw bytes.
    t.auth
        .db
        .run(move |db| {
            let legacy = serde_json::json!({
                "kind": "message", "message_id": "m-legacy", "flow_id": "flow-old",
                "protocol_id": "raw", "message_type": "tcp_segment", "direction": 1,
                "preview": "legacy text", "fields": {}
            })
            .to_string();
            db.execute(
                "INSERT INTO traffic_messages_zstd(id,flow_id,service_id,occurred_ms,data) VALUES(?1,?2,?3,?4,hydra_zstd(?5))",
                rusqlite::params!["m-legacy", "flow-old", "svc", 0i64, legacy],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let page = t.search(mode("00 ff", SearchMode::Hex)).await.unwrap();
    assert_eq!(ids(&page), vec!["c-new"]);
    assert_eq!(
        page.coverage.byte_unavailable, 1,
        "the legacy row is counted as byte-unavailable, never a silent non-match"
    );
    assert!(
        page.coverage.byte_unavailable > 0 || page.coverage.scanned == 1,
        "coverage must distinguish unavailable bytes from scanned-and-absent"
    );

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

/// A capture-preview-only flow (no decoded fields — the production `http`
/// service stores whole packets whose `fields` stay empty) must be found by
/// text `POST` and regex `PO.T` exactly like hex `50 4f 53 54`: all three
/// modes scan the SAME retained rows, text over the stored lossy text of the
/// retained bytes with decoded fields preferred when present.
#[tokio::test]
async fn text_and_regex_find_what_hex_finds_in_capture_preview_only_rows() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![
            capture_bytes(
                "c-one",
                "flow-one",
                1,
                b"POST /api HTTP/1.1\r\nHost: team1.example\r\n\r\n",
            ),
            capture_bytes("c-two", "flow-two", 2, b"POST /login HTTP/1.1\r\n\r\n"),
            // A decoded message row must still be found by the same needle.
            message("m-text", "flow-text", "svc", 3, "plain POST body"),
        ],
    )
    .await;

    let hex = t
        .search(mode("50 4f 53 54", SearchMode::Hex))
        .await
        .unwrap();
    let text = t.search(mode("POST", SearchMode::Text)).await.unwrap();
    let regex = t.search(mode("PO.T", SearchMode::Regex)).await.unwrap();

    assert_eq!(
        ids(&hex),
        vec!["c-two", "c-one"],
        "hex finds the capture-preview rows (newest first)"
    );
    let text_ids = ids(&text);
    for id in ids(&hex) {
        assert!(
            text_ids.contains(&id),
            "text must find what hex finds; missing {id} in {text_ids:?}"
        );
    }
    for id in ids(&regex) {
        assert!(
            text_ids.contains(&id),
            "regex and text agree; {id} only in regex {text_ids:?}"
        );
    }
    assert_eq!(ids(&regex), text_ids, "regex and text scan the same rows");
    assert!(
        text.items.iter().any(|item| item["message_id"] == "m-text"),
        "decoded text rows stay findable"
    );
    for item in &text.items {
        let snippet = item["snippet"].as_str().unwrap();
        assert!(
            snippet.contains("POST"),
            "snippet shows the match: {snippet:?}"
        );
    }

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

// --- Traffic explorer: flow-scoped search, stream_sequence, reverse paging ---

/// A flow-scoped search must exclude other flows, must report the message's
/// real `t.seq` as `stream_sequence`, and must page backwards through the
/// scoped flow's messages via the opaque cursor.
#[tokio::test]
async fn flow_scoped_search_excludes_other_flow_reports_stream_sequence_and_pages_reverse() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![
            message("m-a1", "flow-a", "svc", 1, "SCOPED_NEEDLE one"),
            message("m-a2", "flow-a", "svc", 2, "SCOPED_NEEDLE two"),
            message("m-a3", "flow-a", "svc", 3, "SCOPED_NEEDLE three"),
            message("m-b1", "flow-b", "svc", 4, "SCOPED_NEEDLE other flow"),
            flow_opened("f-b-open", "flow-b", "svc", 5, "SCOPED_NEEDLE.example"),
        ],
    )
    .await;

    // Sanity: the flow row of flow-b is itself a hit without the scope.
    let unscoped = t.search(query("SCOPED_NEEDLE")).await.unwrap();
    assert_eq!(unscoped.items.len(), 5);

    let scoped = t
        .search(SearchQuery {
            flow_id: Some("flow-a".into()),
            ..query("SCOPED_NEEDLE")
        })
        .await
        .unwrap();
    assert_eq!(ids(&scoped), vec!["m-a3", "m-a2", "m-a1"]);

    // The hit sequence is the actual backing `t.seq`, identical to what the
    // flow's message list reports.
    let listed = t
        .messages(
            "flow-a".into(),
            Query {
                limit: Some(50),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let listed_seqs: HashMap<String, i64> = listed
        .items
        .iter()
        .map(|v| {
            (
                v["message_id"].as_str().unwrap().to_owned(),
                v["stream_sequence"].as_i64().unwrap(),
            )
        })
        .collect();
    for hit in &scoped.items {
        let id = hit["message_id"].as_str().unwrap();
        assert_eq!(
            hit["stream_sequence"].as_i64(),
            listed_seqs.get(id).copied(),
            "stream_sequence of {id} is the actual t.seq"
        );
    }

    // Flow hits are scoped too: flow-b's flow row is found, flow-a is not.
    let flow_scope = t
        .search(SearchQuery {
            flow_id: Some("flow-b".into()),
            ..query("SCOPED_NEEDLE.example")
        })
        .await
        .unwrap();
    assert_eq!(ids(&flow_scope), vec!["flow-b"]);
    assert_eq!(
        flow_scope.items[0]["stream_sequence"],
        serde_json::Value::Null
    );

    // Paging in reverse: one hit per request walks the scoped flow newest→oldest.
    let mut page = t
        .search(SearchQuery {
            flow_id: Some("flow-a".into()),
            limit: Some(1),
            ..query("SCOPED_NEEDLE")
        })
        .await
        .unwrap();
    assert_eq!(ids(&page), vec!["m-a3"]);
    let mut seen = vec!["m-a3".to_owned()];
    while let Some(raw) = page.next_cursor.clone() {
        page = t
            .search(SearchQuery {
                flow_id: Some("flow-a".into()),
                after: SearchCursor::parse(&raw),
                limit: Some(1),
                ..query("SCOPED_NEEDLE")
            })
            .await
            .unwrap();
        if page.items.is_empty() {
            assert!(page.next_cursor.is_none(), "exhausted scan ends cleanly");
            break;
        }
        seen.push(ids(&page)[0].clone());
    }
    assert_eq!(seen, vec!["m-a3", "m-a2", "m-a1"]);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

/// Flow-scope validation and messages-only scope behavior.
#[tokio::test]
async fn flow_scoped_search_validates_and_respects_messages_scope() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![
            message("m-scope", "flow-s", "svc", 1, "SCOPEMSGNEEDLE"),
            flow_opened("f-s-open", "flow-s", "svc", 2, "flow-s upstream"),
        ],
    )
    .await;

    for invalid in ["", &(String::from("x").repeat(129))] {
        let error = t
            .search(SearchQuery {
                flow_id: Some(invalid.to_string()),
                ..query("SCOPEMSGNEEDLE")
            })
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("flow"),
            "invalid flow id {invalid:?} must say why: {error}"
        );
    }

    // Messages-only scope never returns the flow row of the same flow.
    let only = t
        .search(SearchQuery {
            flow_id: Some("flow-s".into()),
            scope: SearchScope::Messages,
            ..query("SCOPEMSGNEEDLE")
        })
        .await
        .unwrap();
    assert_eq!(ids(&only), vec!["m-scope"]);

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

/// The coverage flags must describe the truth after the parity fix: the
/// haystack is no longer decoded-only, and claiming "raw capture not
/// searched" would be false — every mode searches the retained stored bytes.
#[tokio::test]
async fn coverage_reports_that_retained_stored_text_is_searched() {
    let (t, path) = setup().await;
    ingest(
        &t,
        vec![message("m-cov", "flow-cov", "svc", 1, "COVERAGE_NEEDLE")],
    )
    .await;
    let page = t.search(query("COVERAGE_NEEDLE")).await.unwrap();
    assert!(
        !page.coverage.decoded_only,
        "the haystack includes stored retained bytes, not only decoded fields"
    );
    assert!(
        page.coverage.raw_history_searched,
        "the retained raw capture is searched; never claim it was not"
    );

    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}
