CREATE TABLE program_secrets(
  request_id INT PRIMARY KEY,
  owner_login VARCHAR(64) NOT NULL,
  scope_id BIGINT,
  username VARCHAR(80) UNIQUE NOT NULL,
  uid VARCHAR(128) UNIQUE NOT NULL,
  masked VARCHAR(64) NOT NULL,
  nonce VARBINARY(12),
  ciphertext VARBINARY(512),
  state ENUM('Active','Inactive','Deleted') NOT NULL,
  FOREIGN KEY(scope_id) REFERENCES permission_projects(id),
  FOREIGN KEY(request_id) REFERENCES java_requests(id),
  INDEX(owner_login,state)
);
-- 删除 AK 后保留审批关联，密文字段清空。
