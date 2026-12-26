-- 每个环境独立执行。保留绑定供回退后再次启用，停用账号不能登录。
CREATE TABLE IF NOT EXISTS feishu_bindings (
  member_id BIGINT NOT NULL PRIMARY KEY,
  app_id VARCHAR(128) NOT NULL,
  tenant_key VARCHAR(128) NOT NULL,
  open_id VARCHAR(128) NOT NULL,
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  UNIQUE KEY feishu_identity (app_id,tenant_key,open_id),
  FOREIGN KEY (member_id) REFERENCES members(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
