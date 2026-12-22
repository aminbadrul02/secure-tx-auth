-- Least-privilege database accounts (MySQL 8). Database: secure_tx
-- NO PASSWORDS ARE STORED IN THIS FILE. The placeholders below are replaced at run time by
-- scripts\apply_db_privileges.ps1, which prompts for them. Never commit real passwords.
--
-- BEFORE: web app connected as root (ALL PRIVILEGES ON *.*)

CREATE DATABASE IF NOT EXISTS secure_tx CHARACTER SET utf8mb4;

-- 1) Schema-owner account: used ONLY by `php artisan migrate`, never by the running web app.
CREATE USER IF NOT EXISTS 'secure_tx_migrator'@'localhost' IDENTIFIED BY '__MIGRATOR_PASSWORD__';
ALTER USER 'secure_tx_migrator'@'localhost' IDENTIFIED BY '__MIGRATOR_PASSWORD__';   -- also rotates an existing password
GRANT ALL PRIVILEGES ON secure_tx.* TO 'secure_tx_migrator'@'localhost';

-- 2) Runtime account: what the web application connects as (DB_USERNAME=secure_tx_app).
CREATE USER IF NOT EXISTS 'secure_tx_app'@'localhost' IDENTIFIED BY '__APP_PASSWORD__';
ALTER USER 'secure_tx_app'@'localhost' IDENTIFIED BY '__APP_PASSWORD__';

-- Business tables: read/insert/update. No DELETE (financial records are never deleted by the app).
GRANT SELECT, INSERT, UPDATE ON secure_tx.users        TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON secure_tx.transactions TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON secure_tx.devices      TO 'secure_tx_app'@'localhost';

-- Audit log: append-only ENFORCED BY THE DATABASE (no UPDATE, no DELETE).
GRANT SELECT, INSERT ON secure_tx.audit_logs TO 'secure_tx_app'@'localhost';

-- Framework tables (session/cache/queue drivers are "database" in .env).
GRANT SELECT, INSERT, UPDATE, DELETE ON secure_tx.sessions              TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON secure_tx.cache                 TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON secure_tx.cache_locks           TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON secure_tx.password_reset_tokens TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON secure_tx.jobs                  TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON secure_tx.job_batches           TO 'secure_tx_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON secure_tx.failed_jobs           TO 'secure_tx_app'@'localhost';

FLUSH PRIVILEGES;

-- Verification (log in as secure_tx_app; each of these MUST be refused):
-- DROP TABLE users;  ALTER TABLE users ADD COLUMN x INT;  DELETE FROM audit_logs;
-- UPDATE audit_logs SET event = 'x';  DELETE FROM transactions;  SELECT * FROM mysql.user;
