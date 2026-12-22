CREATE TABLE IF NOT EXISTS email_registration_challenges (
    email VARCHAR(254) COLLATE utf8mb4_bin PRIMARY KEY,
    challenge_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
    code_digest BINARY(32) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK (attempts <= 5),
    CHECK (consumed IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS registration_rate_limits (
    bucket BINARY(32) PRIMARY KEY,
    window_started_at DATETIME(6) NOT NULL,
    last_requested_at DATETIME(6) NOT NULL,
    request_count INT UNSIGNED NOT NULL
) ENGINE=InnoDB;
