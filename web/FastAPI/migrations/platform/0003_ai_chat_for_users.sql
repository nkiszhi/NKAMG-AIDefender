INSERT INTO role_permissions (role_id, capability)
SELECT roles.id, 'ai.chat' FROM roles
WHERE roles.code = 'user'
ON DUPLICATE KEY UPDATE capability = VALUES(capability);
