import os

import pytest

if not (os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_KEY")):
    pytest.skip(
        "OTP verification script requires SUPABASE_URL and SUPABASE_KEY.",
        allow_module_level=True,
    )

from auth.otp_manager import (
    otp_manager
)


def main():
    email = input("Email: ")
    otp_manager.send_email_otp(email)
    otp = input("Enter OTP: ")
    result = otp_manager.verify_email_otp(email, otp)
    print("Verification Result:", result)


if __name__ == "__main__":
    main()