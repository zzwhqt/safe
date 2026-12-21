-- 仅旧库执行一次，保留所有历史接收位置。
ALTER TABLE delivery_versions DROP CHECK delivery_versions_chk_2,
  ADD CONSTRAINT delivery_destinations_array CHECK (JSON_TYPE(destinations)='ARRAY');
