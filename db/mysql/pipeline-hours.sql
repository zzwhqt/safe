-- 已有交付保留原计量方式。仅新建的按小时交付允许目标字节为零。
SELECT MAX(t.CONSTRAINT_NAME) INTO @old_bytes_check
FROM information_schema.TABLE_CONSTRAINTS t JOIN information_schema.CHECK_CONSTRAINTS c
USING (CONSTRAINT_SCHEMA,CONSTRAINT_NAME)
WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_NAME='deliveries'
AND LOWER(REPLACE(c.CHECK_CLAUSE,'`',''))='(target_bytes > 0)';
SET @ddl=IF(@old_bytes_check IS NULL,'SELECT 1',
  CONCAT('ALTER TABLE deliveries DROP CHECK `',REPLACE(@old_bytes_check,'`','``'),
    '`, ADD COLUMN hours_only BOOLEAN NOT NULL DEFAULT FALSE, ',
    'ADD CONSTRAINT delivery_quantity CHECK ((hours_only=1 AND target_bytes=0) OR (hours_only=0 AND target_bytes>0))'));
PREPARE migration FROM @ddl;
EXECUTE migration;
DEALLOCATE PREPARE migration;
