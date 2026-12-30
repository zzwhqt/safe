-- One row per issued delivery AK. All times are UTC epoch seconds.
CREATE TABLE IF NOT EXISTS oss_ak_meter (
  key_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  request_id INT NOT NULL,
  since_sec BIGINT NOT NULL,
  sealed_before BIGINT NOT NULL,
  sealed_bytes BIGINT NOT NULL DEFAULT 0,
  recent_bytes BIGINT NOT NULL DEFAULT 0,
  through_sec BIGINT NOT NULL DEFAULT 0,
  ended_sec BIGINT,
  FOREIGN KEY (request_id) REFERENCES program_secrets(request_id),
  CHECK (sealed_bytes >= 0 AND recent_bytes >= 0),
  INDEX (request_id,ended_sec)
);

-- Account-level CMS traffic. end_ms is the exclusive-start hour's right boundary.
CREATE TABLE IF NOT EXISTS oss_traffic_hourly (
  account_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  metric ENUM('UserInternetSend','UserIntranetSend') NOT NULL,
  end_ms BIGINT NOT NULL,
  byte_count BIGINT NOT NULL,
  PRIMARY KEY (account_hash,metric,end_ms),
  CHECK (byte_count >= 0 AND MOD(end_ms,3600000) = 0)
);
