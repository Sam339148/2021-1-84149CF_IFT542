-- ---------------------------------------------------------------------------
-- IFT 542 Practical Assignment - schema for the hardened student
-- registration application. PostgreSQL 13+.
-- Applied by `npm run db:migrate`. Contains no data and no credentials.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS users (
  id             INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email          VARCHAR(254) NOT NULL UNIQUE,
  -- Stores an Argon2id (or scrypt) encoded string: algorithm + parameters +
  -- per-user random salt + digest. Never a plaintext or unsalted value.
  password_hash  VARCHAR(255) NOT NULL,
  role           VARCHAR(16)  NOT NULL DEFAULT 'student'
                 CONSTRAINT users_role_allowed CHECK (role IN ('student', 'admin')),
  full_name      VARCHAR(100) NOT NULL,
  matric_no      VARCHAR(24)  NOT NULL UNIQUE,
  phone          VARCHAR(20),
  bio            VARCHAR(500),
  mfa_enabled    BOOLEAN      NOT NULL DEFAULT FALSE,
  totp_secret    VARCHAR(64),
  is_active      BOOLEAN      NOT NULL DEFAULT TRUE,
  created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS courses (
  id            INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code          VARCHAR(12)  NOT NULL UNIQUE,
  title         VARCHAR(120) NOT NULL,
  credit_units  SMALLINT     NOT NULL DEFAULT 3
                CONSTRAINT courses_units_range CHECK (credit_units BETWEEN 1 AND 6),
  capacity      INTEGER      NOT NULL DEFAULT 60
                CONSTRAINT courses_capacity_range CHECK (capacity BETWEEN 1 AND 1000),
  is_open       BOOLEAN      NOT NULL DEFAULT TRUE,
  created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS enrolments (
  id          INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  student_id  INTEGER NOT NULL REFERENCES users(id)   ON DELETE CASCADE,
  course_id   INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
  status      VARCHAR(16) NOT NULL DEFAULT 'registered'
              CONSTRAINT enrolments_status_allowed CHECK (status IN ('registered', 'withdrawn')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_enrolment UNIQUE (student_id, course_id)
);

CREATE TABLE IF NOT EXISTS documents (
  id             INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  owner_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stored_name    VARCHAR(80)  NOT NULL,   -- server-generated UUID filename
  original_name  VARCHAR(120) NOT NULL,   -- display only, never used as a path
  mime_type      VARCHAR(80)  NOT NULL,
  size_bytes     INTEGER      NOT NULL,
  created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_documents_owner ON documents (owner_id);

-- Supports rate limiting and temporary lockout (Task 2, activity 14) and the
-- failed-login evidence trail (Task 3, activity 24).
CREATE TABLE IF NOT EXISTS login_attempts (
  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email        VARCHAR(254) NOT NULL,
  ip_address   VARCHAR(45)  NOT NULL,
  successful   BOOLEAN      NOT NULL DEFAULT FALSE,
  attempted_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_attempts_email_time ON login_attempts (email, attempted_at);
CREATE INDEX IF NOT EXISTS idx_attempts_ip_time    ON login_attempts (ip_address, attempted_at);
