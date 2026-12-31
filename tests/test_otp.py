import os

import pytest

if not (os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_KEY")):
    pytest.skip(
        "OTP integration script requires SUPABASE_URL and SUPABASE_KEY.",
        allow_module_level=True,
    )

from auth.otp_manager import (
    otp_manager
)


def main():
    email = input("Enter your test email: ")
    if email:
        otp_manager.send_email_otp(email)
        print(f"OTP sent to {email}")
    else:
        print("No email provided. Exiting.")


if __name__ == "__main__":
    main()