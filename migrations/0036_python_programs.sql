CREATE TABLE python_programs (
    filter_id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL DEFAULT 'filter' CHECK(kind='filter'),
    source TEXT NOT NULL CHECK(length(CAST(source AS BLOB)) BETWEEN 1 AND 65536),
    sha256 TEXT NOT NULL CHECK(length(sha256)=64),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    FOREIGN KEY(kind,filter_id) REFERENCES control_attribution(kind,id) ON DELETE CASCADE
);
