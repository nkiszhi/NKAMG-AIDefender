CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email_original VARCHAR(254) NOT NULL,
    email_normalized VARCHAR(254) COLLATE utf8mb4_bin NOT NULL UNIQUE,
    display_name VARCHAR(100) NOT NULL,
    password_hash VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status ENUM('active', 'disabled') NOT NULL DEFAULT 'active',
    email_verified_at DATETIME(6) NOT NULL,
    auth_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS roles (
    id SMALLINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
    name VARCHAR(100) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS permissions (
    code VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    name VARCHAR(100) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id SMALLINT UNSIGNED NOT NULL,
    capability VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (role_id, capability),
    FOREIGN KEY (role_id) REFERENCES roles(id),
    FOREIGN KEY (capability) REFERENCES permissions(code)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS user_roles (
    user_id BIGINT UNSIGNED PRIMARY KEY,
    role_id SMALLINT UNSIGNED NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (role_id) REFERENCES roles(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS platform_bootstrap (
    id TINYINT UNSIGNED PRIMARY KEY,
    first_admin_user_id BIGINT UNSIGNED NULL UNIQUE,
    claimed_at DATETIME(6) NULL,
    CHECK (id = 1),
    CHECK ((first_admin_user_id IS NULL AND claimed_at IS NULL)
        OR (first_admin_user_id IS NOT NULL AND claimed_at IS NOT NULL)),
    FOREIGN KEY (first_admin_user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS api_keys (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL UNIQUE,
    key_prefix VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    key_digest BINARY(32) NOT NULL UNIQUE,
    key_ciphertext VARBINARY(1024) NOT NULL,
    nonce BINARY(12) NOT NULL,
    encryption_key_version VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    status ENUM('active', 'disabled') NOT NULL DEFAULT 'active',
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_used_at DATETIME(6) NULL,
    FOREIGN KEY (user_id) REFERENCES users(id),
    CHECK (OCTET_LENGTH(key_ciphertext) > 16),
    CHECK (CHAR_LENGTH(encryption_key_version) > 0)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS user_permission_overrides (
    user_id BIGINT UNSIGNED NOT NULL,
    capability VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    effect ENUM('allow', 'deny') NOT NULL,
    updated_by BIGINT UNSIGNED NOT NULL,
    reason VARCHAR(500) NOT NULL,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (user_id, capability),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (capability) REFERENCES permissions(code),
    FOREIGN KEY (updated_by) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS api_role_policies (
    role_id SMALLINT UNSIGNED NOT NULL,
    capability VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    minute_limit BIGINT UNSIGNED NULL,
    daily_limit BIGINT UNSIGNED NULL,
    lifetime_limit BIGINT UNSIGNED NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (role_id, capability),
    FOREIGN KEY (role_id) REFERENCES roles(id),
    FOREIGN KEY (capability) REFERENCES permissions(code),
    CHECK (enabled IN (0, 1))
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS api_user_policy_overrides (
    user_id BIGINT UNSIGNED NOT NULL,
    capability VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    minute_limit BIGINT UNSIGNED NULL,
    daily_limit BIGINT UNSIGNED NULL,
    lifetime_limit BIGINT UNSIGNED NULL,
    enabled BOOLEAN NULL,
    updated_by BIGINT UNSIGNED NOT NULL,
    reason VARCHAR(500) NOT NULL,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (user_id, capability),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (capability) REFERENCES permissions(code),
    FOREIGN KEY (updated_by) REFERENCES users(id),
    CHECK (enabled IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    actor_user_id BIGINT UNSIGNED NULL,
    action VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    target_type VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    target_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    request_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    sanitized_details JSON NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    INDEX audit_target (target_type, target_id, created_at, id),
    INDEX audit_actor (actor_user_id, created_at, id),
    FOREIGN KEY (actor_user_id) REFERENCES users(id)
) ENGINE=InnoDB;

INSERT INTO roles (code, name) VALUES
    ('user', '普通用户'), ('advanced', '高级用户'), ('admin', '管理员')
ON DUPLICATE KEY UPDATE code = VALUES(code);

INSERT INTO permissions (code, name) VALUES
    ('query.sha256', 'SHA256查询'), ('detection.file', '文件检测'),
    ('detection.url', 'URL检测'), ('community.participate', '参与社区'),
    ('trace.public', '公开样本溯源'), ('stats.platform', '全站统计'),
    ('query.batch', '批量查询'), ('detection.batch', '批量检测'),
    ('download.sample', '样本下载'), ('download.report', '报告下载'),
    ('notification.email', '检测结果邮件'), ('admin.users', '账号与权限管理'),
    ('admin.community', '社区管理'), ('admin.policy', '系统策略管理'),
    ('admin.analytics', '后台运营分析')
ON DUPLICATE KEY UPDATE code = VALUES(code);

INSERT INTO role_permissions (role_id, capability)
SELECT roles.id, permissions.code FROM roles CROSS JOIN permissions
WHERE roles.code = 'admin'
    OR (roles.code = 'advanced' AND permissions.code NOT LIKE 'admin.%')
    OR (roles.code = 'user' AND permissions.code IN
        ('query.sha256', 'detection.file', 'detection.url', 'community.participate'))
ON DUPLICATE KEY UPDATE capability = VALUES(capability);

INSERT INTO platform_bootstrap (id) VALUES (1)
ON DUPLICATE KEY UPDATE id = VALUES(id);
