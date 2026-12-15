-- 只在一次性测试库执行，任何与预期不符的错误都会令 CI 失败。
DELIMITER //
CREATE PROCEDURE check_business_rules()
BEGIN
  DECLARE duplicates INT DEFAULT 0;
  DECLARE invalid_rows INT DEFAULT 0;
  DECLARE missing_refs INT DEFAULT 0;
  INSERT INTO members(id,login,display_name,password_hash) VALUES(1,'user1','甲','fixture'),(2,'user2','乙','fixture');
  INSERT INTO projects(id,title,description,owner_id,target_bytes,deadline)
    VALUES(1,'项目','测试',1,1000,'2030-05-01');
  INSERT INTO deliveries(id,project_id,title,applicant_id,sender_id,planned_at,deadline,target_bytes)
    VALUES(1,1,'首批',1,2,'2030-04-01','2030-04-02',100),
          (2,1,'次批',1,2,'2030-04-01','2030-04-03',100);
  INSERT INTO delivery_versions(delivery_id,revision,editor_id,form_snapshot,oss_prefixes,destinations,duplicate_confirmed_at)
    SELECT id,1,1,JSON_OBJECT(),JSON_ARRAY('bucket/a'),JSON_ARRAY('target'),IF(id=2,NOW(),NULL) FROM deliveries;
  INSERT INTO delivery_batches SELECT id,1,'B1',100,3600,'manifest' FROM deliveries;
  INSERT INTO approvals(id,kind,applicant_id,delivery_id,revision,requested,decision,reviewer_id,approved_snapshot,decided_at)
    VALUES(1,'DELIVERY',1,1,1,JSON_OBJECT(),'APPROVED',2,JSON_OBJECT(),NOW());
  UPDATE deliveries SET state='ACTIVE' WHERE id=1;
  INSERT INTO permission_projects(id,name,delivery_id) VALUES(1,'首批',1);
  INSERT INTO principals(id,cloud_uid,external_id,kind,member_id,scope_id)
    VALUES(1,'cloud','ram','PERSON_CONSOLE',1,NULL),(2,'cloud','app','PROJECT_API',NULL,1);
  INSERT INTO permission_projects(id,name) VALUES(2,'其他项目');
  INSERT INTO permission_members(scope_id,member_id) VALUES(1,1),(2,1);
  INSERT INTO principals(id,cloud_uid,external_id,kind,member_id,scope_id)
    VALUES(3,'cloud','role','ROLE',NULL,1),
          (4,'cloud','api','PERSON_API',1,NULL),
          (5,'cloud','group','API_GROUP',NULL,1),
          (6,'other','ram','PERSON_CONSOLE',1,NULL),
          (7,'cloud','outsider','PERSON_CONSOLE',2,NULL),
          (8,'cloud','other-role','ROLE',NULL,2);
  INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
    VALUES(1,3,1,1,1,'cloud','ROLE','PERSON_CONSOLE'),
          (1,5,4,1,1,'cloud','API_GROUP','PERSON_API');
  INSERT INTO credentials(id,principal_id,principal_kind,kind,masked_id,vault_ref,issued_at)
    VALUES(1,2,'PROJECT_API','AK','***','fixture/1',NOW());
  INSERT INTO usage_events(source,event_key,scope_id,principal_id,credential_id,operation,byte_count,occurred_at)
    VALUES('OSS','bucket/1',1,2,1,'GetObject',60,NOW()),('OSS','bucket/2',1,2,1,'GetObject',60,NOW());
  BEGIN
    DECLARE CONTINUE HANDLER FOR 1062 SET duplicates=duplicates+1;
    INSERT INTO delivery_batches VALUES(1,1,'B1',100,3600,'manifest');
    INSERT INTO permission_projects(name,delivery_id) VALUES('重复',1);
    INSERT INTO usage_events(source,event_key,operation,byte_count,occurred_at) VALUES('OSS','bucket/1','GetObject',60,NOW());
  END;
  BEGIN
    DECLARE CONTINUE HANDLER FOR 3819 SET invalid_rows=invalid_rows+1;
    INSERT INTO credentials(principal_id,principal_kind,kind,masked_id,vault_ref,issued_at)
      VALUES(1,'PERSON_CONSOLE','AK','***','fixture/2',NOW());
    INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
      VALUES(1,3,4,1,1,'cloud','ROLE','PERSON_API');
    INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
      VALUES(1,5,1,1,1,'cloud','API_GROUP','PERSON_CONSOLE');
    UPDATE deliveries SET state='COMPLETED',completed_by=2,completed_at=NOW(),final_sent_bytes=80,final_target_bytes=100 WHERE id=1;
    INSERT INTO approvals(kind,applicant_id,requested,decision,decided_at) VALUES('ACCOUNT',1,JSON_OBJECT(),'REJECTED',NOW());
  END;
  BEGIN
    DECLARE CONTINUE HANDLER FOR 1452 SET missing_refs=missing_refs+1;
    INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
      VALUES(1,3,6,1,1,'cloud','ROLE','PERSON_CONSOLE');
    INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
      VALUES(1,3,7,1,2,'cloud','ROLE','PERSON_CONSOLE');
    INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
      VALUES(1,3,7,1,1,'cloud','ROLE','PERSON_CONSOLE');
    INSERT INTO principal_bindings(scope_id,group_or_role_id,account_id,approval_id,member_id,cloud_uid,target_kind,account_kind)
      VALUES(1,8,1,1,1,'cloud','ROLE','PERSON_CONSOLE');
    INSERT INTO delivery_batches VALUES(1,9,'B2',100,3600,'manifest');
  END;
  IF duplicates<>3 OR invalid_rows<>5 OR missing_refs<>5 OR
    (SELECT SUM(byte_count) FROM usage_events)<>120 OR (SELECT state FROM deliveries WHERE id=1)<>'ACTIVE' THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Business constraint regression';
  END IF;
  UPDATE deliveries SET state='COMPLETED',completed_by=2,completed_at=NOW(),final_sent_bytes=80,
    final_target_bytes=100,early_reason='客户确认提前结束' WHERE id=1;
END//
DELIMITER ;
START TRANSACTION;
CALL check_business_rules();
ROLLBACK;
DROP PROCEDURE check_business_rules;
