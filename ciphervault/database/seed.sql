-- CipherVault sample data. Demo logins (LOCAL TESTING ONLY, never load in production):
--   admin@ciphervault.local / Admin@12345
--   demo@ciphervault.local  / Demo@12345
-- Sample encrypted files are created by `flask --app wsgi seed-db` (password: Vault@Demo1).
INSERT OR IGNORE INTO users (id, name, email, password_hash, role) VALUES
 (1, 'Ava Admin', 'admin@ciphervault.local', 'scrypt:32768:8:1$b75AlmKWQeuAzJHl$f27392fccd493a624a35f6976f80f0ae3c7a5a7de6bf1270fda99a98e616388ed06d6f1cd3e4c3f180730d2e2a6a4617f2b9e35bcb3a29eb54346bd7f0877ee3', 'admin'),
 (2, 'Dev Demo',  'demo@ciphervault.local',  'scrypt:32768:8:1$udN2deGfhhFpHNpJ$72bd48e09454733017d5fa57d949e9b3a6f1b34bee6f170ef2832049f78ab762c05fd7479f1a218f2130423df04678be3a9b9f69c48e517c58735c259ff125ce', 'user');

INSERT INTO activity_log (user_id, action, detail, ip_address, created_at)
SELECT 2, 'register', 'Account created', '127.0.0.1', '2026-11-01T09:00:00Z'
WHERE NOT EXISTS (SELECT 1 FROM activity_log WHERE user_id = 2 AND action = 'register');
