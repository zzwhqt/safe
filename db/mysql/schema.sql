-- MySQL 8.4，空库初始化。所有连接使用 UTC，外部标识区分大小写。
SET time_zone = '+00:00';
SET NAMES utf8mb4;
SET default_storage_engine = InnoDB;

CREATE TABLE members (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  login VARCHAR(128) NOT NULL UNIQUE,
  display_name VARCHAR(128) NOT NULL,
  password_hash VARBINARY(512) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  preferences JSON,
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE member_roles (
  member_id BIGINT NOT NULL,
  role_code ENUM('DEVELOPER','CTO','CEO') NOT NULL,
  PRIMARY KEY(member_id,role_code),
  FOREIGN KEY(member_id) REFERENCES members(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE projects (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  title VARCHAR(200) NOT NULL,
  description TEXT NOT NULL,
  owner_id BIGINT NOT NULL,
  target_bytes BIGINT UNSIGNED NOT NULL CHECK(target_bytes > 0),
  deadline DATETIME(6) NOT NULL,
  state ENUM('WAITING','ACTIVE','STOPPED','COMPLETED') NOT NULL DEFAULT 'WAITING',
  completed_by BIGINT,
  completed_at DATETIME(6),
  deleted_at DATETIME(6),
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_event_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  FOREIGN KEY(owner_id) REFERENCES members(id),
  FOREIGN KEY(completed_by) REFERENCES members(id),
  CHECK((state='COMPLETED')=(completed_at IS NOT NULL)),
  CHECK((completed_by IS NULL)=(completed_at IS NULL)),
  CHECK(deleted_at IS NULL OR state='WAITING'),
  INDEX(owner_id,state,deadline)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE project_members (
  project_id BIGINT NOT NULL,
  member_id BIGINT NOT NULL,
  PRIMARY KEY(project_id,member_id),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  FOREIGN KEY(member_id) REFERENCES members(id),
  INDEX(member_id,project_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE deliveries (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  project_id BIGINT NOT NULL,
  title VARCHAR(200) NOT NULL,
  applicant_id BIGINT NOT NULL,
  sender_id BIGINT NOT NULL,
  planned_at DATETIME(6) NOT NULL,
  deadline DATETIME(6) NOT NULL,
  target_bytes BIGINT UNSIGNED NOT NULL,
  hours_only BOOLEAN NOT NULL DEFAULT FALSE,
  CONSTRAINT delivery_quantity CHECK ((hours_only=1 AND target_bytes=0) OR (hours_only=0 AND target_bytes>0)),
  revision INT UNSIGNED NOT NULL DEFAULT 1,
  state ENUM('PENDING','ACTIVE','STOPPED','COMPLETED','REJECTED','WITHDRAWN') NOT NULL DEFAULT 'PENDING',
  completed_by BIGINT,
  completed_at DATETIME(6),
  final_sent_bytes BIGINT UNSIGNED,
  final_target_bytes BIGINT UNSIGNED,
  early_reason TEXT,
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_event_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  FOREIGN KEY(applicant_id) REFERENCES members(id),
  FOREIGN KEY(sender_id) REFERENCES members(id),
  FOREIGN KEY(completed_by) REFERENCES members(id),
  CHECK(deadline >= planned_at),
  CHECK((state='COMPLETED')=(completed_at IS NOT NULL)),
  CHECK((completed_at IS NULL)=(completed_by IS NULL)),
  CHECK((completed_at IS NULL)=(final_sent_bytes IS NULL)),
  CHECK((completed_at IS NULL)=(final_target_bytes IS NULL)),
  CHECK(final_target_bytes IS NULL OR (final_target_bytes=target_bytes AND
    (final_sent_bytes>=final_target_bytes OR CHAR_LENGTH(TRIM(COALESCE(early_reason,'')))>0))),
  INDEX(project_id,state,last_event_at),
  INDEX(sender_id,state,deadline),
  INDEX(applicant_id,created_at),
  INDEX(state,deadline)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- 每次修订保留当时的目标、来源、例外确认和清单。历史版本禁止覆盖。
CREATE TABLE delivery_versions (
  delivery_id BIGINT NOT NULL,
  revision INT UNSIGNED NOT NULL,
  editor_id BIGINT NOT NULL,
  form_snapshot JSON NOT NULL,
  oss_prefixes JSON NOT NULL,
  destinations JSON NOT NULL,
  duplicate_confirmed_at DATETIME(6),
  late_confirmed_at DATETIME(6),
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY(delivery_id,revision),
  FOREIGN KEY(delivery_id) REFERENCES deliveries(id),
  FOREIGN KEY(editor_id) REFERENCES members(id),
  CHECK(JSON_TYPE(oss_prefixes)='ARRAY' AND JSON_LENGTH(oss_prefixes)>0),
  CONSTRAINT delivery_destinations_array CHECK(JSON_TYPE(destinations)='ARRAY')
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE delivery_batches (
  delivery_id BIGINT NOT NULL,
  revision INT UNSIGNED NOT NULL,
  board_batch_id VARCHAR(160) NOT NULL,
  total_bytes BIGINT UNSIGNED NOT NULL,
  duration_seconds BIGINT UNSIGNED NOT NULL,
  manifest_ref VARCHAR(512) NOT NULL,
  PRIMARY KEY(delivery_id,revision,board_batch_id),
  FOREIGN KEY(delivery_id,revision) REFERENCES delivery_versions(delivery_id,revision),
  INDEX(board_batch_id,delivery_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE permission_projects (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(200) NOT NULL,
  delivery_id BIGINT UNIQUE COMMENT '普通权限项目为空，每个获批交付独立一个',
  archived_at DATETIME(6),
  UNIQUE(id,delivery_id),
  FOREIGN KEY(delivery_id) REFERENCES deliveries(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE permission_members (
  scope_id BIGINT NOT NULL,
  member_id BIGINT NOT NULL,
  is_owner BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY(scope_id,member_id),
  FOREIGN KEY(scope_id) REFERENCES permission_projects(id),
  FOREIGN KEY(member_id) REFERENCES members(id),
  INDEX(member_id,scope_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE approvals (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  kind ENUM('ACCOUNT','POLICY','PROJECT','MEMBERSHIP','ROLE','DELIVERY','EXTENSION') NOT NULL,
  applicant_id BIGINT NOT NULL,
  scope_id BIGINT,
  delivery_id BIGINT,
  revision INT UNSIGNED,
  requested JSON NOT NULL,
  request_key VARBINARY(128) NOT NULL COMMENT '服务端规范化的申请目标及变更指纹，重试时保持一致',
  risk_report JSON,
  decision ENUM('PENDING','APPROVED','REJECTED','WITHDRAWN') NOT NULL DEFAULT 'PENDING',
  reviewer_id BIGINT,
  approved_snapshot JSON,
  reason TEXT,
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  decided_at DATETIME(6),
  pending_key VARBINARY(128) GENERATED ALWAYS AS (IF(decision='PENDING',request_key,NULL)) STORED,
  pending_delivery BIGINT GENERATED ALWAYS AS (IF(kind='DELIVERY' AND decision='PENDING',delivery_id,NULL)) STORED,
  UNIQUE(applicant_id,kind,pending_key),
  UNIQUE KEY one_pending_delivery(pending_delivery),
  UNIQUE(id,decision),
  CHECK(OCTET_LENGTH(request_key)>0),
  FOREIGN KEY(scope_id,delivery_id) REFERENCES permission_projects(id,delivery_id),
  CHECK(kind<>'EXTENSION' OR scope_id IS NOT NULL),
  FOREIGN KEY(applicant_id) REFERENCES members(id),
  FOREIGN KEY(reviewer_id) REFERENCES members(id),
  FOREIGN KEY(scope_id) REFERENCES permission_projects(id),
  FOREIGN KEY(delivery_id,revision) REFERENCES delivery_versions(delivery_id,revision),
  CHECK((delivery_id IS NULL)=(revision IS NULL)),
  CHECK(kind NOT IN ('DELIVERY','EXTENSION') OR delivery_id IS NOT NULL),
  CHECK((decision IN ('APPROVED','REJECTED'))=(reviewer_id IS NOT NULL)),
  CHECK((decision='PENDING')=(decided_at IS NULL)),
  CHECK((decision='APPROVED')=(approved_snapshot IS NOT NULL)),
  CHECK(decision<>'REJECTED' OR CHAR_LENGTH(TRIM(COALESCE(reason,'')))>0),
  INDEX(decision,kind,created_at),
  INDEX(applicant_id,created_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- 账号、组和角色是独立云主体。组和角色没有登录密码。
CREATE TABLE principals (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  cloud_uid VARCHAR(80) NOT NULL,
  external_id VARCHAR(200) NOT NULL,
  kind ENUM('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API','CONSOLE_GROUP','API_GROUP','ROLE') NOT NULL,
  member_id BIGINT,
  scope_id BIGINT,
  expires_at DATETIME(6),
  disabled_at DATETIME(6),
  UNIQUE(cloud_uid,external_id),
  UNIQUE(id,kind),
  UNIQUE(id,scope_id,cloud_uid,kind),
  UNIQUE(id,member_id,cloud_uid,kind),
  FOREIGN KEY(member_id) REFERENCES members(id),
  FOREIGN KEY(scope_id) REFERENCES permission_projects(id),
  CHECK((kind IN ('PERSON_CONSOLE','PERSON_API'))=(member_id IS NOT NULL)),
  CHECK((member_id IS NULL)<>(scope_id IS NULL))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE principal_bindings (
  scope_id BIGINT NOT NULL,
  group_or_role_id BIGINT NOT NULL,
  account_id BIGINT NOT NULL,
  approval_id BIGINT NOT NULL,
  expires_at DATETIME(6),
  member_id BIGINT NOT NULL,
  cloud_uid VARCHAR(80) NOT NULL,
  target_kind ENUM('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API','CONSOLE_GROUP','API_GROUP','ROLE') NOT NULL,
  account_kind ENUM('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API','CONSOLE_GROUP','API_GROUP','ROLE') NOT NULL,
  PRIMARY KEY(group_or_role_id,account_id),
  FOREIGN KEY(scope_id,member_id) REFERENCES permission_members(scope_id,member_id),
  FOREIGN KEY(group_or_role_id,scope_id,cloud_uid,target_kind)
    REFERENCES principals(id,scope_id,cloud_uid,kind),
  FOREIGN KEY(account_id,member_id,cloud_uid,account_kind)
    REFERENCES principals(id,member_id,cloud_uid,kind),
  CHECK((target_kind IN ('ROLE','CONSOLE_GROUP') AND account_kind='PERSON_CONSOLE')
     OR (target_kind='API_GROUP' AND account_kind='PERSON_API')),
  approval_state ENUM('PENDING','APPROVED','REJECTED','WITHDRAWN') NOT NULL DEFAULT 'APPROVED',
  CHECK(approval_state='APPROVED'),
  FOREIGN KEY(approval_id,approval_state) REFERENCES approvals(id,decision)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE policy_grants (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  principal_id BIGINT NOT NULL,
  approval_id BIGINT NOT NULL,
  policy_name VARCHAR(200) NOT NULL,
  policy_version VARCHAR(64) NOT NULL,
  document JSON NOT NULL,
  valid_from DATETIME(6) NOT NULL,
  expires_at DATETIME(6),
  revoked_at DATETIME(6),
  CHECK(expires_at IS NULL OR expires_at>valid_from),
  FOREIGN KEY(principal_id) REFERENCES principals(id),
  approval_state ENUM('PENDING','APPROVED','REJECTED','WITHDRAWN') NOT NULL DEFAULT 'APPROVED',
  CHECK(approval_state='APPROVED'),
  FOREIGN KEY(approval_id,approval_state) REFERENCES approvals(id,decision),
  INDEX(principal_id,revoked_at,expires_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE credentials (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  principal_id BIGINT NOT NULL,
  principal_kind ENUM('PERSON_CONSOLE','PERSON_API','PROJECT_CONSOLE','PROJECT_API','CONSOLE_GROUP','API_GROUP','ROLE') NOT NULL,
  kind ENUM('PASSWORD','AK','STS') NOT NULL,
  masked_id VARCHAR(128) NOT NULL,
  vault_ref VARCHAR(255) NOT NULL UNIQUE,
  issued_at DATETIME(6) NOT NULL,
  expires_at DATETIME(6),
  revoked_at DATETIME(6),
  FOREIGN KEY(principal_id,principal_kind) REFERENCES principals(id,kind),
  CHECK(expires_at IS NULL OR expires_at>issued_at),
  CHECK((kind='PASSWORD' AND principal_kind IN ('PERSON_CONSOLE','PROJECT_CONSOLE'))
     OR (kind='AK' AND principal_kind IN ('PERSON_API','PROJECT_API'))
     OR (kind='STS' AND principal_kind='ROLE' AND expires_at IS NOT NULL)),
  INDEX(revoked_at,expires_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE cloud_jobs (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  approval_id BIGINT NOT NULL,
  operation_key VARCHAR(190) NOT NULL UNIQUE,
  state ENUM('QUEUED','RUNNING','DONE','FAILED') NOT NULL,
  attempts INT UNSIGNED NOT NULL DEFAULT 0,
  next_attempt DATETIME(6) NOT NULL,
  result_ref VARCHAR(255),
  approval_state ENUM('PENDING','APPROVED','REJECTED','WITHDRAWN') NOT NULL DEFAULT 'APPROVED',
  CHECK(approval_state='APPROVED'),
  FOREIGN KEY(approval_id,approval_state) REFERENCES approvals(id,decision),
  INDEX(state,next_attempt)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE cloud_resources (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  scope_id BIGINT NOT NULL,
  cloud_uid VARCHAR(80) NOT NULL,
  region_code VARCHAR(64) NOT NULL,
  resource_type VARCHAR(64) NOT NULL,
  external_id VARCHAR(160) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  released_at DATETIME(6),
  UNIQUE(cloud_uid,region_code,resource_type,external_id),
  FOREIGN KEY(scope_id) REFERENCES permission_projects(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE usage_events (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  source ENUM('OSS','ACTION_TRAIL','NETWORK','CUSTOMER_RECEIPT') NOT NULL,
  event_key VARCHAR(512) NOT NULL COMMENT '云账号、桶和请求 ID 或来源事件唯一键',
  scope_id BIGINT,
  principal_id BIGINT,
  credential_id BIGINT,
  actor_id BIGINT,
  resource_id BIGINT,
  operation VARCHAR(100) NOT NULL,
  network_type ENUM('INTERNAL','PUBLIC','UNKNOWN') NOT NULL DEFAULT 'UNKNOWN',
  byte_count BIGINT UNSIGNED,
  occurred_at DATETIME(6) NOT NULL,
  UNIQUE(source,event_key),
  FOREIGN KEY(scope_id) REFERENCES permission_projects(id),
  FOREIGN KEY(principal_id) REFERENCES principals(id),
  FOREIGN KEY(credential_id) REFERENCES credentials(id),
  FOREIGN KEY(actor_id) REFERENCES members(id),
  FOREIGN KEY(resource_id) REFERENCES cloud_resources(id),
  INDEX(scope_id,source,occurred_at),
  INDEX(credential_id,occurred_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE audit_events (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  actor_id BIGINT,
  project_id BIGINT,
  delivery_id BIGINT,
  approval_id BIGINT,
  action_name VARCHAR(100) NOT NULL,
  details JSON NOT NULL,
  occurred_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  FOREIGN KEY(actor_id) REFERENCES members(id),
  FOREIGN KEY(project_id) REFERENCES projects(id),
  FOREIGN KEY(delivery_id) REFERENCES deliveries(id),
  FOREIGN KEY(approval_id) REFERENCES approvals(id),
  INDEX(project_id,occurred_at,id),
  INDEX(delivery_id,occurred_at,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE notifications (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  member_id BIGINT NOT NULL,
  event_id BIGINT NOT NULL,
  title VARCHAR(255) NOT NULL,
  read_at DATETIME(6),
  hidden_at DATETIME(6),
  UNIQUE(member_id,event_id),
  FOREIGN KEY(member_id) REFERENCES members(id),
  FOREIGN KEY(event_id) REFERENCES audit_events(id),
  CHECK(hidden_at IS NULL OR read_at IS NOT NULL),
  INDEX(member_id,hidden_at,read_at,id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
