# Telegram Management Pro

A self-hosted Telegram channel scheduler with Supabase Postgres + Storage. It includes channels, post queue, bulk scheduling endpoint, media upload, video/GIF/photo/text delivery, recurring daily/weekly posts, drafts, templates, pause/resume, retry, and JSON backup.

## Important setup

1. Create a Supabase project.
2. In Supabase > SQL Editor, run `schema.sql`.
3. In Supabase > Project Settings > API, copy Project URL and **service_role** key. Keep the service_role key secret.
4. Create Render Web Service from this repository.
   - Build: `npm install`
   - Start: `npm start`
   - Node: 20+
5. Add Render Environment Variables:
   - `SUPABASE_URL`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `SUPABASE_BUCKET=telegram-media`
   - `ADMIN_PIN` (choose a private PIN)
6. Deploy. Open the site, enter your Admin PIN, and add each channel's bot token and channel ID.
7. Make each bot an administrator of its channel with permission to post.

## Existing data

This is a new Supabase-backed version. It does not automatically import the old Render `data.json` or `settings.json`. Export or copy any still-needed posts before switching. Bot tokens are not included in backups.

## Notes

- Supabase Storage bucket `telegram-media` is created by `schema.sql`.
- The app uses the service_role key only on the server. Never put it in `public/index.html`.
- For production, enable Supabase project security controls, rotate exposed Telegram bot tokens, and configure a reliable Render worker/always-on plan. Render free instances can sleep; scheduled delivery is not guaranteed while asleep.
- Weekly repeat uses UTC weekday numbers (`0` Sunday through `6` Saturday) in the API payload. The simple UI currently offers daily and weekly modes.
\n## Media support\n- Text-only posts, photos, animated GIFs and videos are supported in the single-post composer.\n- For video, use MP4 where possible. The current bulk scheduler accepts text rows; media posts are created individually through Create Post.\n- Supabase bucket MIME allowlist includes common image and video types. If you already ran an earlier schema.sql, update the bucket allowed MIME types in Supabase Storage settings to include video/mp4 and video/quicktime.\n