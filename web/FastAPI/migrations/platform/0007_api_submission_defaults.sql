INSERT INTO api_role_policies (role_id,capability,minute_limit,daily_limit,lifetime_limit,enabled)
SELECT id,'detection.file',CASE WHEN code='user' THEN 4 ELSE 20 END,
       CASE WHEN code='user' THEN 500 ELSE 5000 END,NULL,TRUE
FROM roles WHERE code IN ('user','advanced','admin')
ON DUPLICATE KEY UPDATE capability=VALUES(capability);
