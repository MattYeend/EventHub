CREATE TABLE user_mfa (
    user_id          BIGINT UNSIGNED NOT NULL,
    secret_encrypted VARBINARY(255)  NOT NULL,
    enabled          TINYINT(1)      NOT NULL DEFAULT 0,
    last_used_step   BIGINT UNSIGNED NOT NULL DEFAULT 0,
    created_at       TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id),
    CONSTRAINT fk_mfa_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci