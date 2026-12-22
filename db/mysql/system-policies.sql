-- Public RAM templates only. No user, credential or grant data.
CREATE TABLE IF NOT EXISTS ram_system_policy (
    policy_name VARCHAR(200) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    description TEXT NOT NULL,
    document JSON NOT NULL,
    fetched_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (policy_name,version_id),
    CHECK (JSON_TYPE(document)='OBJECT' AND JSON_CONTAINS_PATH(document,'one','$.Statement'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
