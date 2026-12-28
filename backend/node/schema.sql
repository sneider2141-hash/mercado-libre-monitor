CREATE TABLE IF NOT EXISTS oauth_account (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  user_id text NOT NULL, nickname text NOT NULL,
  encrypted_tokens text NOT NULL, expires_at timestamptz NOT NULL,
  needs_auth boolean NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS oauth_pending (
  state_hash text PRIMARY KEY, session_id text NOT NULL,
  verifier_encrypted text NOT NULL, expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS tracked (
  item_id text PRIMARY KEY, title text, seller_id text, category_id text, item_status text,
  price numeric(18,2), regular_price numeric(18,2),
  previous_price numeric(18,2), currency text NOT NULL DEFAULT 'COP',
  checked_at timestamptz, last_attempt timestamptz, next_check timestamptz NOT NULL DEFAULT now(),
  last_error text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS tracked_due ON tracked(next_check);
CREATE TABLE IF NOT EXISTS price_history (
  id bigserial PRIMARY KEY, item_id text NOT NULL REFERENCES tracked(item_id) ON DELETE CASCADE,
  price numeric(18,2) NOT NULL, regular_price numeric(18,2), observed_at timestamptz NOT NULL DEFAULT now(),
  item_status text NOT NULL
);
CREATE INDEX IF NOT EXISTS history_lookup ON price_history(item_id,observed_at DESC);
CREATE TABLE IF NOT EXISTS monitor_state (
  singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
  pause_until timestamptz NOT NULL DEFAULT now()
);
INSERT INTO monitor_state(singleton) VALUES(true) ON CONFLICT DO NOTHING;
