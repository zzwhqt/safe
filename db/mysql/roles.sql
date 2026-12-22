-- 只有已核验的 RAM 角色才写入生效绑定。
DELIMITER //
CREATE PROCEDURE sync_role(IN item JSON,IN scope_key BIGINT,IN aid BIGINT)
BEGIN
  DECLARE cloud CHAR(64);
  DECLARE account_key BIGINT;
  DECLARE who BIGINT;
  DECLARE pid BIGINT;
  DECLARE expiry DATETIME(6);
  SELECT account_hash INTO cloud FROM cloud_context WHERE id=1;
  IF scope_key IS NOT NULL AND item->>'$.arn' IS NOT NULL THEN
    SELECT p.id,p.member_id INTO account_key,who FROM principals p
      JOIN test_targets t ON t.uid=p.external_id WHERE t.id=item->>'$.target' AND p.cloud_uid=cloud AND p.kind='PERSON_CONSOLE' AND p.disabled_at IS NULL;
    IF item->>'$.status'='已生效' AND (account_key IS NULL OR who IS NULL OR NOT EXISTS(
      SELECT 1 FROM permission_members WHERE scope_id=scope_key AND member_id=who)) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='SAFE:项目角色缺少有效的组成员或 RAM 绑定';
    END IF;
    INSERT INTO principals(cloud_uid,external_id,kind,scope_id) VALUES(cloud,item->>'$.arn','ROLE',scope_key)
      ON DUPLICATE KEY UPDATE disabled_at=NULL;
    SELECT id INTO pid FROM principals WHERE cloud_uid=cloud AND external_id=item->>'$.arn';
    DELETE FROM principal_bindings WHERE group_or_role_id=pid;
    UPDATE policy_grants SET revoked_at=UTC_TIMESTAMP(6) WHERE principal_id=pid AND revoked_at IS NULL;
    IF item->>'$.status'='已生效' THEN
      IF CAST(item->>'$.until' AS UNSIGNED)>0 THEN
        SET expiry=TIMESTAMPADD(MICROSECOND,CAST(item->>'$.until' AS UNSIGNED)*1000,'1970-01-01 00:00:00');
      END IF;
      INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind,expires_at)
        VALUES(scope_key,pid,account_key,aid,who,cloud,'ROLE','PERSON_CONSOLE',expiry);
      INSERT INTO policy_grants(principal_id,approval_id,policy_name,policy_version,document,valid_from,expires_at)
        VALUES(pid,aid,item->>'$.role','Custom',item->'$.policy',UTC_TIMESTAMP(6),expiry);
    ELSE
      UPDATE principals SET disabled_at=UTC_TIMESTAMP(6) WHERE id=pid;
    END IF;
  END IF;
END//
CREATE TRIGGER approval_role AFTER UPDATE ON approvals FOR EACH ROW
BEGIN
  IF NEW.kind='ROLE' AND NEW.decision='APPROVED' AND NEW.scope_id IS NOT NULL
    AND (OLD.scope_id IS NULL OR NOT(OLD.approved_snapshot <=> NEW.approved_snapshot)) THEN
    CALL sync_role(NEW.approved_snapshot,NEW.scope_id,NEW.id);
  END IF;
END//
DELIMITER ;
