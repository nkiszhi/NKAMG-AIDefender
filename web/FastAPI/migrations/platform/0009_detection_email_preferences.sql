CREATE TABLE IF NOT EXISTS user_detection_email_preferences (
    user_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    single_email_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    batch_email_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO user_detection_email_preferences (user_id, single_email_enabled, batch_email_enabled)
SELECT user_id, FALSE, detection_email_enabled FROM user_notification_preferences;
