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

-- 仅追加新事件。收件人由审批和绑定关系确定，不把飞书身份或审批原文写入队列。
CREATE TABLE IF NOT EXISTS feishu_outbox (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  approval_id BIGINT NOT NULL,
  member_id BIGINT NOT NULL,
  phase ENUM('SUBMITTED','REVIEW','APPROVED','REJECTED') NOT NULL,
  state ENUM('PENDING','SENT','SKIPPED','FAILED') NOT NULL DEFAULT 'PENDING',
  attempts INT NOT NULL DEFAULT 0,
  created_at DATETIME(6) NOT NULL,
  next_at DATETIME(6) NOT NULL,
  UNIQUE KEY feishu_once (approval_id,phase),
  KEY feishu_due (state,next_at,id),
  FOREIGN KEY (member_id) REFERENCES feishu_bindings(member_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- record_request 也会给直授和自动下发临时插入 PENDING 行。只接受原始快照确实待审的申请。
DELIMITER //
CREATE TRIGGER IF NOT EXISTS feishu_submit AFTER INSERT ON approvals FOR EACH ROW
BEGIN
  IF NEW.decision='PENDING' AND NEW.requested->>'$.status' IN ('待审批','待 CTO 审批') AND COALESCE(NEW.requested->>'$.direct','false')<>'true' THEN
    INSERT INTO feishu_outbox(approval_id,member_id,phase,created_at,next_at)
      SELECT NEW.id,m.id,IF(m.id=NEW.applicant_id,'SUBMITTED','REVIEW'),UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)
      FROM members m JOIN feishu_bindings f ON f.member_id=m.id
      WHERE m.enabled=1 AND (m.id=NEW.applicant_id OR
        (m.login=IF(NEW.kind IN ('DELIVERY','EXTENSION'),'ceo','cto') AND
         EXISTS(SELECT 1 FROM member_roles r WHERE r.member_id=m.id AND r.role_code=UPPER(m.login))));
  END IF;
END//
CREATE TRIGGER IF NOT EXISTS feishu_decide AFTER UPDATE ON approvals FOR EACH ROW
BEGIN
  IF OLD.decision='PENDING' AND NEW.decision IN ('APPROVED','REJECTED')
     AND OLD.requested->>'$.status' IN ('待审批','待 CTO 审批') AND COALESCE(NEW.requested->>'$.direct','false')<>'true' THEN
    INSERT INTO feishu_outbox(approval_id,member_id,phase,created_at,next_at)
      SELECT NEW.id,m.id,CAST(NEW.decision AS CHAR),UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)
      FROM members m JOIN feishu_bindings f ON f.member_id=m.id
      WHERE m.id=NEW.applicant_id AND m.enabled=1;
  END IF;
END//
DELIMITER ;
