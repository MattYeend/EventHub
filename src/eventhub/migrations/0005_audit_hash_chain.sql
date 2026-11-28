ALTER TABLE audit_log
    ADD COLUMN prev_hash BINARY(32) NULL,
    ADD COLUMN row_hash  BINARY(32) NULL
-- split
CREATE TABLE audit_chain (
    id   TINYINT UNSIGNED NOT NULL,
    head BINARY(32)       NOT NULL,
    PRIMARY KEY (id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci
-- split
INSERT INTO audit_chain (id, head) VALUES (1, UNHEX(REPEAT('00', 64)))