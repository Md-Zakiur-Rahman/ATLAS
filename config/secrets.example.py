import os

SUPABASE_URL = os.getenv("SUPABASE_URL", "https://your-project-ref.supabase.co")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
SUPABASE_KEY = os.getenv("SUPABASE_KEY", SUPABASE_SERVICE_ROLE_KEY)

RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
SMTP_FROM = os.getenv("SMTP_FROM", "you@example.com")
TEST_EMAIL = os.getenv("TEST_EMAIL", "you@example.com")
SIMULATOR_EMAIL = os.getenv("SIMULATOR_EMAIL", "you@example.com")

# Backward-compatible optional SMTP vars.
SMTP_EMAIL = os.getenv("SMTP_EMAIL", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")