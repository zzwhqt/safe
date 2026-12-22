-- 仅在 CI 临时库执行
INSERT INTO cloud_context VALUES(1,REPEAT('0',64));
INSERT INTO members(login,display_name,password_hash) VALUES('cto','审批人','fixture'),('zhao','申请人','fixture');
INSERT INTO member_roles SELECT id,IF(login='cto','CTO','DEVELOPER') FROM members;
INSERT INTO test_targets VALUES ('ram-lin-xiao','safe-lab-fixture','fake-uid',1,'[]');
CALL sync_console('ram-lin-xiao','fake-uid',JSON_ARRAY());
DELIMITER //
CREATE PROCEDURE assert_count(actual INT,expected INT)
BEGIN
  IF actual<>expected THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='live relations failed'; END IF;
END//
DELIMITER ;
START TRANSACTION;
INSERT INTO java_requests VALUES (901,'oss',JSON_OBJECT('id',901,'root',901,'creator',0,'personal',CAST('false' AS JSON),'name','数据库测试','status','待审批','ids',JSON_ARRAY('ram-lin-xiao')));
UPDATE java_requests SET data=JSON_SET(data,'$.status','已批准','$.cloudTarget','safe-lab-g-901','$.cloudPolicy','safe-lab-p-901','$.final',JSON_ARRAY()) WHERE id=901;
CALL assert_count((SELECT COUNT(*) FROM principal_bindings WHERE target_kind='CONSOLE_GROUP'),1);
CALL assert_count((SELECT COUNT(*) FROM policy_grants WHERE policy_name='safe-lab-p-901'),1);
INSERT INTO java_requests VALUES(902,'projectRole',JSON_OBJECT('root',901,'applicant','zhao','target','ram-lin-xiao','tag','test','role','testrole','arn','test:arn','status','已生效','policy',JSON_OBJECT()));
CALL assert_count((SELECT COUNT(*) FROM principal_bindings WHERE target_kind='ROLE'),1);
UPDATE java_requests SET data=JSON_SET(data,'$.status','已撤销') WHERE id=902;
CALL assert_count((SELECT COUNT(*) FROM principals WHERE kind='ROLE' AND disabled_at IS NOT NULL),1);
ROLLBACK;
DROP PROCEDURE assert_count;
