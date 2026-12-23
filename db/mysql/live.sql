-- 在新库 safe_live 内依次加载 schema.sql、live.sql。运行快照与规范化数据同事务。
CREATE VIEW users AS SELECT login AS id,display_name AS name,
    LOWER(role_code) AS role,CONVERT(password_hash USING utf8mb4) AS password
    FROM members JOIN member_roles ON members.id=member_roles.member_id WHERE enabled=1;
CREATE TABLE java_keys(actor VARCHAR(64), k CHAR(36), fp CHAR(64) NOT NULL, PRIMARY KEY(actor,k));
CREATE TABLE java_requests(id INT PRIMARY KEY, family VARCHAR(32) NOT NULL, data JSON NOT NULL, INDEX(family,id));
CREATE TABLE java_events(seq BIGINT PRIMARY KEY AUTO_INCREMENT,actor VARCHAR(64), action VARCHAR(128),
    target VARCHAR(512),at VARCHAR(64),snapshot JSON NOT NULL);
CREATE TABLE preferences(actor VARCHAR(64) PRIMARY KEY,data JSON NOT NULL);
CREATE TABLE test_targets(id VARCHAR(64) PRIMARY KEY,name VARCHAR(128) UNIQUE NOT NULL,uid VARCHAR(128) NOT NULL,
    created INT NOT NULL, policies JSON NOT NULL);
CREATE TABLE console_logins(uid VARCHAR(128) PRIMARY KEY,login VARCHAR(255),nonce VARBINARY(12),secret VARBINARY(512),active INT);
CREATE TABLE session_roles(policy VARCHAR(128) PRIMARY KEY,role VARCHAR(128) UNIQUE NOT NULL);
CREATE TABLE session_tickets(id VARCHAR(128) PRIMARY KEY,actor VARCHAR(64),grant_id INT,uid VARCHAR(128),deadline BIGINT,
    used INT,FOREIGN KEY(grant_id) REFERENCES java_requests(id),INDEX(actor,used,deadline));
ALTER TABLE projects ADD public_id CHAR(36) UNIQUE, ADD version INT DEFAULT 1,
    ADD spec JSON, ADD UNIQUE(title);
ALTER TABLE deliveries ADD batch_code VARCHAR(80) UNIQUE;
ALTER TABLE approvals ADD request_id INT UNIQUE, ADD UNIQUE(kind,delivery_id,revision,request_id);
ALTER TABLE permission_projects ADD root_request INT UNIQUE;

-- 仅在一处兼容旧账号别名，后续关联使用 members.id。
CREATE OR REPLACE VIEW member_accounts AS
  SELECT id,login,CASE login WHEN 'zhao' THEN 'ram-lin-xiao' WHEN 'wang' THEN 'ram-zhao-yu'
    WHEN 'zhou' THEN 'ram-zhou-ming' WHEN 'xiaoyang' THEN 'ram-xiaoyang' WHEN 'lihong' THEN 'ram-lihong'
    ELSE CONCAT('ram-user-',login) END AS account_ref
  FROM members WHERE login NOT IN ('cto','ceo');
DELIMITER //
CREATE TRIGGER audit_insert AFTER INSERT ON java_events FOR EACH ROW
BEGIN
  DECLARE who BIGINT;
  DECLARE aid BIGINT;
  DECLARE recipient BIGINT;
  SELECT MAX(id) INTO who FROM members WHERE login=NEW.actor;
  SELECT MAX(id),MAX(applicant_id) INTO aid,recipient FROM approvals
    WHERE request_id=IF(NEW.snapshot->>'$.id' REGEXP '^[0-9]+$',CAST(NEW.snapshot->>'$.id' AS UNSIGNED),NULL);
  INSERT INTO audit_events(actor_id,approval_id,action_name,details,occurred_at)
    VALUES(who,aid,NEW.action,JSON_OBJECT('actor',NEW.actor,'target',NEW.target,'snapshot',NEW.snapshot),
    STR_TO_DATE(LEFT(NEW.at,19),'%Y-%m-%dT%H:%i:%s'));
  IF recipient IS NOT NULL AND recipient<>who THEN
    INSERT INTO notifications(member_id,event_id,title) VALUES(recipient,LAST_INSERT_ID(),NEW.action);
  END IF;
END//
CREATE TRIGGER preferences_insert AFTER INSERT ON preferences FOR EACH ROW
BEGIN
  UPDATE members SET preferences=NEW.data WHERE login=NEW.actor;
END//
CREATE PROCEDURE record_request(IN rid INT,IN family_name VARCHAR(32),IN item JSON)
record_body:
BEGIN
  DECLARE applicant BIGINT;
  DECLARE reviewer BIGINT;
  DECLARE scope_key BIGINT;
  DECLARE aid BIGINT;
  DECLARE kind_code VARCHAR(32);
  DECLARE result VARCHAR(32);
  DECLARE who VARCHAR(64);
  DECLARE user_key VARCHAR(64);
  DECLARE root_id INT;
  -- 申请者与授权对象独立核实
  SET kind_code=CASE WHEN family_name='grants' THEN 'ACCOUNT' WHEN family_name='projectRole' THEN 'ROLE'
    WHEN item->>'$.membership'='true' THEN 'MEMBERSHIP'
    WHEN family_name='oss' AND item->>'$.personal'='false' AND item->>'$.previous' IS NULL THEN 'PROJECT' ELSE 'POLICY' END;
  SET result=CASE WHEN item->>'$.status' LIKE '待%审批' THEN 'PENDING'
    WHEN item->>'$.status'='已驳回' THEN 'REJECTED' ELSE 'APPROVED' END;
  SET who=COALESCE(item->>'$.applicant',item->>'$.creatorLogin',ELT(1+CAST(COALESCE(item->>'$.person',item->>'$.creator') AS UNSIGNED),'zhao','wang','zhou','xiaoyang','lihong'));
  IF item->>'$.direct'='true' THEN SET who='cto'; END IF;
  SELECT id INTO applicant FROM members WHERE login=who;
  IF applicant IS NULL THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:找不到申请人，请核对工作台成员档案'; END IF;
  IF result<>'PENDING' THEN
    SELECT id INTO reviewer FROM members WHERE login=IF(item->>'$.by'='yuan.rizheng','ceo','cto');
  END IF;
  IF result<>'PENDING' AND reviewer IS NULL THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:找不到审批人，请核对工作台成员档案'; END IF;
  SET root_id=CAST(item->>'$.root' AS UNSIGNED);
  IF family_name='oss' AND item->>'$.personal'='false' AND result='APPROVED' THEN
    INSERT INTO permission_projects(name,root_request) VALUES(item->>'$.name',root_id)
      ON DUPLICATE KEY UPDATE name=item->>'$.name';
    SELECT id INTO scope_key FROM permission_projects WHERE root_request=root_id;
    DELETE FROM principal_bindings WHERE scope_id=scope_key AND target_kind='CONSOLE_GROUP';
    DELETE FROM permission_members WHERE scope_id=scope_key AND NOT EXISTS(
      SELECT 1 FROM JSON_TABLE(item,'$.ids[*]' COLUMNS (account_name VARCHAR(64) PATH '$')) a
      JOIN member_accounts m ON m.account_ref=a.account_name
      WHERE m.id=permission_members.member_id);
    INSERT INTO permission_members(scope_id,member_id,is_owner)
      SELECT scope_key,m.id,IF(item->'$.owners' IS NOT NULL,JSON_CONTAINS(item->'$.owners',JSON_QUOTE(a.account_name)),COALESCE(m.login=COALESCE(j.data->>'$.creatorLogin',ELT(1+CAST(j.data->>'$.creator' AS UNSIGNED),'zhao','wang','zhou','xiaoyang','lihong')),0))
      FROM JSON_TABLE(item,'$.ids[*]' COLUMNS (account_name VARCHAR(64) PATH '$')) a
      JOIN member_accounts m ON m.account_ref=a.account_name
      JOIN java_requests j ON j.id=root_id
      ON DUPLICATE KEY UPDATE is_owner=permission_members.is_owner;
    IF JSON_LENGTH(item->'$.ids')<>(SELECT COUNT(*) FROM permission_members WHERE scope_id=scope_key) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:组成员身份不完整，请核对 RAM 关联';
    END IF;
  END IF;
  IF root_id IS NOT NULL THEN
    SELECT MAX(id) INTO scope_key FROM permission_projects WHERE root_request=root_id;
  END IF;
  IF family_name='oss' AND item->>'$.localOnly'='true' AND item->>'$.teamOp'='create' THEN
    LEAVE record_body;
  END IF;
  IF NOT EXISTS(SELECT 1 FROM approvals WHERE request_id=rid) THEN
    INSERT INTO approvals(kind,applicant_id,scope_id,requested,request_key,request_id)
      VALUES(kind_code,applicant,scope_key,item,SHA2(CONCAT(family_name,':',COALESCE(item->>'$.account',item->>'$.target',item->>'$.name',item->>'$.operation',''),':',COALESCE(item->>'$.content',item->>'$.tag','')),256),rid);
  END IF;
  IF result<>'PENDING' THEN
    UPDATE approvals SET decision=result,reviewer_id=reviewer,scope_id=COALESCE(scope_key,scope_id),
      approved_snapshot=IF(result='APPROVED',item,NULL),reason=COALESCE(NULLIF(item->>'$.note',''),item->>'$.reason','审批处理'),
      decided_at=COALESCE(decided_at,UTC_TIMESTAMP(6)) WHERE request_id=rid;
    SELECT id INTO aid FROM approvals WHERE request_id=rid;
    IF result='APPROVED' AND JSON_LENGTH(item->'$.receipts')>0 THEN
      INSERT INTO cloud_jobs(approval_id,operation_key,state,attempts,next_attempt,result_ref)
        VALUES(aid,CONCAT('receipt-',rid,'-',SHA2(CAST(item->'$.receipts' AS CHAR),256)),'DONE',1,UTC_TIMESTAMP(6),CONCAT('java_requests/',rid))
        ON DUPLICATE KEY UPDATE result_ref=CONCAT('java_requests/',rid);
    END IF;
  END IF;
END//
CREATE TRIGGER request_insert AFTER INSERT ON java_requests FOR EACH ROW
BEGIN
  CALL record_request(NEW.id,NEW.family,NEW.data);
END//
CREATE TRIGGER request_update AFTER UPDATE ON java_requests FOR EACH ROW
BEGIN
  IF NEW.data->>'$.status'='已撤回' THEN
    UPDATE approvals SET decision='WITHDRAWN',decided_at=UTC_TIMESTAMP(6),reason='申请人撤回'
      WHERE request_id=NEW.id AND decision='PENDING';
    IF ROW_COUNT()<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Request is not pending'; END IF;
  ELSE
    CALL record_request(NEW.id,NEW.family,NEW.data);
  END IF;
END//
DELIMITER ;

CREATE TABLE IF NOT EXISTS execution_log (
  task CHAR(36) PRIMARY KEY, family VARCHAR(40) NOT NULL, request_ref VARCHAR(80) NOT NULL,
  actor VARCHAR(128) NOT NULL, subject VARCHAR(128) NOT NULL, started DATETIME(6) NOT NULL,
  state VARCHAR(24) NOT NULL, steps JSON NOT NULL, reason VARCHAR(240) NOT NULL DEFAULT '',
  resolution JSON NULL,
  INDEX(started),INDEX(state,started)
);
CREATE TABLE IF NOT EXISTS oss_write_lock(bucket VARCHAR(64) CHARACTER SET ascii PRIMARY KEY);
CREATE TABLE IF NOT EXISTS schema_history(version INT PRIMARY KEY, applied_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6),digest CHAR(64) NOT NULL);
