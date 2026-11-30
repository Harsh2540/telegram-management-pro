# Telegram Management Pro — Clipboard Paste Update

This update adds direct clipboard image/video paste to the Create Post composer for Telegram Web workflows.

## Use
1. Open Telegram Web and copy an image.
2. Open Telegram Management Pro → Create Post.
3. Select Photo or GIF (or paste while the composer is open; the media type is detected automatically).
4. Click the paste area or Message / Caption field and press Ctrl+V.
5. Confirm the preview, add a caption, choose date/time, and schedule.

You can also drag an image/video into the paste area or use the normal file picker. Media is uploaded to the existing Supabase Storage bucket through the existing `/api/upload` route.

## Clipboard limitations
Browsers only expose media data that the source application actually places on the clipboard. If Telegram Web copies only an image URL/HTML preview instead of image bytes, direct paste cannot retrieve the original file; save/download it from Telegram Web and use the file picker. Animated GIFs remain animated only when the clipboard supplies the original `image/gif` file. Some browsers/apps place a PNG preview on the clipboard, which will paste as a still image.

## Deploy
Replace the repository files with this ZIP's contents, preserving `public/index.html` inside the `public` folder. Do not upload the ZIP itself. No Supabase SQL changes or new environment variables are required. Render should redeploy after the GitHub commit.
