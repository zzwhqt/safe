CREATE TABLE IF NOT EXISTS ecs_cost_day (
  bill_day DATE NOT NULL,
  instance_id VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  root_id INT NOT NULL,
  labels JSON NOT NULL,
  observed_at DATETIME NOT NULL,
  charges JSON,
  synced_at DATETIME,
  failed BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY(bill_day,instance_id,root_id),
  INDEX(root_id,bill_day)
);
