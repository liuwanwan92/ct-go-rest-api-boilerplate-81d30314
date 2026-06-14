-- Add is_active column to users table for account enable/disable support
ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT TRUE;
CREATE INDEX idx_users_is_active ON users(is_active);
