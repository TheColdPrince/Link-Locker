-- Link Locker schema (MySQL 5.7+ / MariaDB 10.3+)

CREATE TABLE IF NOT EXISTS link_locker_links (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    short_code    VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    original_url  TEXT NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    scope         ENUM('guest', 'member') NOT NULL DEFAULT 'guest',
    open_count    INT UNSIGNED NOT NULL DEFAULT 0,
    created_at    DATETIME NOT NULL,
    expires_at    DATETIME NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uniq_short_code (short_code),
    KEY idx_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS link_locker_attempts (
    id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    client_key   CHAR(64) CHARACTER SET ascii NOT NULL,
    action       ENUM('unlock', 'create') NOT NULL,
    attempted_at DATETIME NOT NULL,
    PRIMARY KEY (id),
    KEY idx_client_action_time (client_key, action, attempted_at),
    KEY idx_attempted_at (attempted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
