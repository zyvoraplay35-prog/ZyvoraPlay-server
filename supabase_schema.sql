-- ============================================================
-- ZYVORA PLAY — SUPABASE POSTGRESQL TABLO SEMASI
-- Bu dosyanin tamamini kopyalayip Supabase -> SQL Editor -> Run ile 1 kez calistirin.
-- ============================================================

CREATE TABLE IF NOT EXISTS public.zyvora_users (
  email TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  token TEXT,
  player_id TEXT,
  player_name TEXT,
  gold BIGINT DEFAULT 0,
  diamonds BIGINT DEFAULT 0,
  xp BIGINT DEFAULT 0,
  vip_level INTEGER DEFAULT 0,
  profile JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_zyvora_users_token ON public.zyvora_users (token);
CREATE INDEX IF NOT EXISTS idx_zyvora_users_player_id ON public.zyvora_users (player_id);

CREATE TABLE IF NOT EXISTS public.zyvora_login_logs (
  id BIGSERIAL PRIMARY KEY,
  action TEXT NOT NULL,
  email TEXT NOT NULL,
  player_name TEXT,
  player_id TEXT,
  date_text TEXT,
  time_text TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_zyvora_login_logs_created ON public.zyvora_login_logs (created_at DESC);

-- Guvenlik: Public anon erisim kapali; sadece sunucudaki SERVICE_ROLE_KEY tam erisime sahiptir.
ALTER TABLE public.zyvora_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.zyvora_login_logs ENABLE ROW LEVEL SECURITY;
