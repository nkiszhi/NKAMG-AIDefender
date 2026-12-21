INSERT INTO permissions (code, name) VALUES
    ('ai.chat', 'AI安全问答')
ON DUPLICATE KEY UPDATE name = VALUES(name);

INSERT INTO role_permissions (role_id, capability)
SELECT roles.id, 'ai.chat' FROM roles
WHERE roles.code IN ('advanced', 'admin')
ON DUPLICATE KEY UPDATE capability = VALUES(capability);
