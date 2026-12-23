-- 从约束定义定位旧限制，避免依赖 MySQL 自动命名。重复执行不改变已升级的库。
SELECT MAX(t.CONSTRAINT_NAME) INTO @legacy_destination_check
FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c
USING (CONSTRAINT_SCHEMA,CONSTRAINT_NAME)
WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME='delivery_versions'
AND LOWER(c.CHECK_CLAUSE) LIKE '%json_length%destinations%';
SET @ddl=IF(@legacy_destination_check IS NULL,'SELECT 1',
  CONCAT('ALTER TABLE delivery_versions DROP CHECK `',REPLACE(@legacy_destination_check,'`','``'),
    '`, ADD CONSTRAINT delivery_destinations_array CHECK (JSON_TYPE(destinations)=''ARRAY'')'));
PREPARE migration FROM @ddl;
EXECUTE migration;
DEALLOCATE PREPARE migration;
