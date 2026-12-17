-- The eviction candidate query filters whole closed flows with
-- json_type(data,'$.closed'); that decompressed every flow row (a
-- `hydra_text` view expression) for every candidate scan, on the single
-- writer, inside ingest transactions. A plain indexed column answers it
-- without touching the blob.
ALTER TABLE traffic_flows_zstd ADD COLUMN closed_ms INTEGER;
CREATE INDEX traffic_flow_closed ON traffic_flows_zstd(service_id, closed_ms, seq);
-- Backfill from the stored JSON, then keep the column current on every
-- write: the flow_closed upsert paths set both together.
UPDATE traffic_flows_zstd
SET closed_ms = json_extract(hydra_text(data), '$.closed.at_ms')
WHERE json_type(hydra_text(data), '$.closed') = 'object';
-- The candidate queries read the view (`traffic_flows`), so the column must
-- be exposed there too. Dropping the view drops its INSTEAD OF triggers, so
-- they are recreated identically to 0038.
DROP VIEW traffic_flows;
CREATE VIEW traffic_flows AS SELECT seq,id,service_id,occurred_ms,client_ip,hydra_text(data) AS data,closed_ms FROM traffic_flows_zstd;
CREATE TRIGGER traffic_flows_insert INSTEAD OF INSERT ON traffic_flows BEGIN INSERT OR IGNORE INTO traffic_flows_zstd(seq,id,service_id,occurred_ms,client_ip,data) VALUES(NEW.seq,NEW.id,NEW.service_id,NEW.occurred_ms,NEW.client_ip,hydra_zstd(NEW.data)); END;
CREATE TRIGGER traffic_flows_delete INSTEAD OF DELETE ON traffic_flows BEGIN DELETE FROM traffic_flows_zstd WHERE seq=OLD.seq; END;
CREATE TRIGGER traffic_flows_update INSTEAD OF UPDATE ON traffic_flows BEGIN UPDATE traffic_flows_zstd SET id=NEW.id,service_id=NEW.service_id,occurred_ms=NEW.occurred_ms,client_ip=NEW.client_ip,data=hydra_zstd(NEW.data) WHERE seq=OLD.seq; END;
