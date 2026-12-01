# TeleManager Pro — Mobile login and clean UI

## Features
- Register and log in with an Indian 10-digit mobile number and password.
- No OTP, SMS provider, or SMS fee. Mobile format is validated, but ownership is not verified.
- Passwords use salted scrypt hashes; session tokens are random and stored hashed, expiring after 30 days.
- Existing workspace data is claimed by the first account on registration after an owner-only setup key check.
- Cleaner graphite/emerald styling, spacing, and mobile-friendly authentication.
- Existing PWA assets and Telegram scheduling features are retained.

## Before deployment
1. Set a strong `OWNER_SETUP_KEY` environment variable in Render before first registration. Share it only with the existing workspace owner. It is required only for the first account; after the legacy workspace is claimed, later users can register normally.
2. Confirm the existing base schema and scheduler/media/link tables are already installed in Supabase.
3. Run `auth-multitenant-setup.sql` in Supabase SQL Editor. This migration adds account tables and owner columns; it does not replace the existing base schema.
4. Deploy this branch to Render.
5. Register the existing owner's mobile number first. The first account claims the unassigned existing data.
6. Other accounts will have separate owner-scoped records.

Password recovery by mobile is not included because it requires SMS/OTP. Keep the password safe.
