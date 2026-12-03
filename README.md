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


## Telegram per-post STOP / RESUME controls

This feature uses a separate private Telegram control bot. It does not change the channel-publishing bots already connected in TeleManager Pro.

1. Create a new bot with **@BotFather**. Do not reuse a channel publishing bot.
2. In Render, add the environment variable `TELEGRAM_CONTROL_BOT_TOKEN` with the new bot token. Keep it server-side; never put it in the browser or commit it.
3. Run the updated `auth-multitenant-setup.sql` migration in Supabase SQL Editor. It is safe to re-run and adds the per-post hold and Telegram linking tables.
4. Deploy this branch to Render.
5. Log in to TeleManager Pro, open **Channels**, and select **Connect Telegram control bot**. Telegram opens the bot chat; press **Start** to link your account.
6. Before each scheduled post (within about one minute of its scheduled time), the bot sends a private alert with **STOP THIS POST**. If you do nothing, the post sends at its original scheduled time. STOP holds only that post. RESUME releases it for immediate delivery.

The control bot uses Telegram long polling and removes any webhook configured on that dedicated control bot. Do not use the same bot token for another webhook integration. The channel publishing bots remain unchanged.
