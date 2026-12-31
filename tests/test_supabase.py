import os

import pytest

if not (os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_KEY")):
    pytest.skip(
        "Supabase integration test requires SUPABASE_URL and SUPABASE_KEY.",
        allow_module_level=True,
    )

from database.client import supabase


def test_supabase_connection():
    response = supabase.table("auth").select("*").execute()
    assert response is not None