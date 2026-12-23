-- 只在 safe_live 使用。测试号由部署时的固定账号指纹识别。
CREATE TABLE cloud_context (id TINYINT PRIMARY KEY CHECK(id=1), account_hash CHAR(64) NOT NULL);
DELIMITER //
CREATE PROCEDURE sync_console(IN requested_account VARCHAR(64),IN cloud_user VARCHAR(128),IN policies_json JSON)
BEGIN
  DECLARE who BIGINT;
  DECLARE cloud CHAR(64);
  DECLARE pid BIGINT;
  DECLARE aid BIGINT;
  SELECT account_hash INTO cloud FROM cloud_context WHERE id=1;
  SELECT a.id INTO who FROM member_accounts a WHERE a.account_ref=requested_account;
  IF who IS NULL OR cloud_user IS NULL OR cloud_user='' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:个人 RAM 尚未绑定工作台成员'; END IF;
  IF cloud_user<>'' AND who IS NOT NULL THEN
    INSERT INTO principals(cloud_uid,external_id,kind,member_id) VALUES(cloud,cloud_user,'PERSON_CONSOLE',who)
      ON DUPLICATE KEY UPDATE disabled_at=NULL;
    SELECT id INTO pid FROM principals WHERE cloud_uid=cloud AND external_id=cloud_user AND member_id=who AND kind='PERSON_CONSOLE';
    IF pid IS NULL THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:个人 RAM 所属成员不一致'; END IF;
    IF EXISTS(SELECT 1 FROM console_logins WHERE uid=cloud_user AND active=1) THEN
      INSERT INTO credentials(principal_id,principal_kind,kind,masked_id,vault_ref,issued_at)
      VALUES(pid,'PERSON_CONSOLE','PASSWORD',CONCAT('***',RIGHT(cloud_user,4)),CONCAT('console/',cloud_user),UTC_TIMESTAMP(6))
      ON DUPLICATE KEY UPDATE revoked_at=NULL;
    END IF;
    SELECT MAX(id) INTO aid FROM approvals WHERE decision='APPROVED' AND
     (approved_snapshot->>'$.account'=requested_account OR approved_snapshot->>'$.cloudTarget'=(SELECT name FROM test_targets WHERE id=requested_account));
    IF aid IS NOT NULL THEN
      UPDATE policy_grants SET revoked_at=UTC_TIMESTAMP(6) WHERE principal_id=pid AND revoked_at IS NULL
        AND policy_version IN ('System','DirectCustom') AND NOT JSON_CONTAINS(policies_json,JSON_QUOTE(policy_name));
      INSERT INTO policy_grants(principal_id,approval_id,policy_name,policy_version,document,valid_from)
      SELECT pid,aid,n,IF(n LIKE 'Custom/%','DirectCustom','System'),
        JSON_OBJECT('PolicyName',IF(n LIKE 'Custom/%',SUBSTRING(n,8),n),'PolicyType',IF(n LIKE 'Custom/%','Custom','System')),UTC_TIMESTAMP(6)
        FROM JSON_TABLE(policies_json,'$[*]' COLUMNS(n VARCHAR(200) PATH '$')) pol
        WHERE NOT EXISTS(SELECT 1 FROM policy_grants g WHERE g.principal_id=pid AND g.policy_name=pol.n AND g.revoked_at IS NULL);
    END IF;
  END IF;
END//
CREATE TRIGGER close_console AFTER DELETE ON test_targets FOR EACH ROW
BEGIN
  DECLARE pid BIGINT;
  SELECT MAX(id) INTO pid FROM principals WHERE external_id=OLD.uid AND kind='PERSON_CONSOLE';
  UPDATE credentials SET revoked_at=UTC_TIMESTAMP(6) WHERE principal_id=pid AND revoked_at IS NULL;
  UPDATE policy_grants SET revoked_at=UTC_TIMESTAMP(6) WHERE principal_id=pid AND revoked_at IS NULL;
  UPDATE principals SET disabled_at=UTC_TIMESTAMP(6) WHERE id=pid;
END//
CREATE TRIGGER normalize_request AFTER UPDATE ON java_requests FOR EACH ROW FOLLOWS request_update
BEGIN
  DECLARE who VARCHAR(64);
  DECLARE cloud CHAR(64);
  DECLARE pid BIGINT;
  DECLARE scope_key BIGINT;
  DECLARE aid BIGINT;
  DECLARE item JSON;
  SET item=NEW.data;
  SELECT account_hash INTO cloud FROM cloud_context WHERE id=1;
  SELECT MAX(id),MAX(scope_id) INTO aid,scope_key FROM approvals WHERE request_id=NEW.id AND decision='APPROVED';
  IF aid IS NOT NULL AND NEW.family IN ('grants','personal') AND COALESCE(item->>'$.operation','')<>'close' THEN
    SET who=COALESCE(item->>'$.account',item->>'$.targetAccount',ELT(1+CAST(item->>'$.person' AS UNSIGNED),'ram-lin-xiao','ram-zhao-yu','ram-zhou-ming','ram-xiaoyang','ram-lihong'));
    CALL sync_console(who,(SELECT uid FROM test_targets WHERE id=who),(SELECT policies FROM test_targets WHERE id=who));
  END IF;
  IF aid IS NOT NULL AND NEW.family='program' AND item->>'$.operation'='approve' THEN
    SELECT p.id INTO pid FROM principals p JOIN program_secrets k ON k.uid=p.external_id
      WHERE k.request_id=COALESCE(CAST(item->>'$.targetKey' AS UNSIGNED),NEW.id)
        AND p.cloud_uid=cloud AND p.disabled_at IS NULL AND p.scope_id <=> k.scope_id AND k.scope_id <=> scope_key
        AND p.kind IN ('PERSON_API','PERSON_CONSOLE','PROJECT_API','PROJECT_CONSOLE');
    IF pid IS NULL THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:项目或个人凭证与云身份不匹配，请核对归属'; END IF;
    IF item->>'$.targetKey' IS NOT NULL THEN
      UPDATE policy_grants SET revoked_at=UTC_TIMESTAMP(6) WHERE principal_id=pid AND revoked_at IS NULL
        AND policy_version IN ('System','DirectCustom');
    END IF;
    INSERT INTO policy_grants(principal_id,approval_id,policy_name,policy_version,document,valid_from)
      SELECT pid,aid,n,IF(n LIKE 'Custom/%','DirectCustom','System'),
        JSON_OBJECT('PolicyName',IF(n LIKE 'Custom/%',SUBSTRING(n,8),n),'PolicyType',IF(n LIKE 'Custom/%','Custom','System')),UTC_TIMESTAMP(6)
      FROM JSON_TABLE(COALESCE(item->'$.bindings',item->'$.policies'),'$[*]' COLUMNS(n VARCHAR(200) PATH '$')) pol;
  END IF;
  IF aid IS NOT NULL AND item->'$.approvedDocument' IS NOT NULL THEN
    UPDATE policy_grants SET document=item->'$.approvedDocument' WHERE approval_id=aid AND policy_version='DirectCustom';
  END IF;
END//
CREATE PROCEDURE normalize_group(IN rid INT,IN item JSON)
BEGIN
  DECLARE pid BIGINT;
  DECLARE aid BIGINT;
  DECLARE scope_key BIGINT;
  DECLARE cloud CHAR(64);
  SELECT account_hash INTO cloud FROM cloud_context WHERE id=1;
  SELECT MAX(id),MAX(scope_id) INTO aid,scope_key FROM approvals WHERE request_id=rid AND decision='APPROVED';
  IF aid IS NOT NULL AND item->>'$.cloudTarget' IS NOT NULL THEN
    IF item->>'$.personal'='false' THEN
      INSERT INTO principals(cloud_uid,external_id,kind,scope_id) VALUES(cloud,item->>'$.cloudTarget','CONSOLE_GROUP',scope_key)
        ON DUPLICATE KEY UPDATE disabled_at=NULL;
      SELECT id INTO pid FROM principals WHERE cloud_uid=cloud AND external_id=item->>'$.cloudTarget';
      INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
        SELECT scope_key,pid,p.id,aid,p.member_id,cloud,'CONSOLE_GROUP','PERSON_CONSOLE'
        FROM principals p JOIN permission_members pm ON p.member_id=pm.member_id AND pm.scope_id=scope_key
        WHERE p.cloud_uid=cloud AND p.kind='PERSON_CONSOLE' AND p.disabled_at IS NULL;
    ELSE
      SELECT p.id INTO pid FROM principals p JOIN test_targets t ON p.external_id=t.uid WHERE t.name=item->>'$.cloudTarget' AND p.cloud_uid=cloud AND p.kind='PERSON_CONSOLE' AND p.disabled_at IS NULL;
      IF pid IS NULL THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:未找到个人授权对应的 RAM 身份'; END IF;
    END IF;
    IF COALESCE(item->>'$.membership','false')<>'true' THEN
      UPDATE policy_grants g JOIN approvals a ON a.id=g.approval_id SET g.revoked_at=UTC_TIMESTAMP(6)
       WHERE g.principal_id=pid AND g.revoked_at IS NULL AND a.approved_snapshot->>'$.root'=item->>'$.root';
      IF item->>'$.cloudPolicy'<>'' THEN
        INSERT INTO policy_grants(principal_id,approval_id,policy_name,policy_version,document,valid_from)
          VALUES(pid,aid,item->>'$.cloudPolicy','Custom',item->'$.final',UTC_TIMESTAMP(6));
      END IF;
    END IF;
  END IF;
END//
CREATE TRIGGER group_insert AFTER INSERT ON java_requests FOR EACH ROW FOLLOWS request_insert
BEGIN
  IF NEW.family='oss' THEN CALL normalize_group(NEW.id,NEW.data); END IF;
END//
CREATE TRIGGER group_update AFTER UPDATE ON java_requests FOR EACH ROW FOLLOWS normalize_request
BEGIN
  IF NEW.family='oss' THEN CALL normalize_group(NEW.id,NEW.data); END IF;
END//
DELIMITER ;
