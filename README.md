# ICON Studio — Hardened Cloudflare Pages + Live KV CMS

## Free Deployment (5 Minutes)
1. Push this folder to a private GitHub repository (`.gitignore` blocks `.env` and `.dev.vars` automatically).
2. In Cloudflare Dashboard -> **Workers & Pages** -> **Create Application** -> **Pages** -> **Connect to Git**.
3. Set Build Output Directory to `public` (no build command needed).
4. Create a free **Cloudflare KV** namespace named `STUDIO_KV` and bind it to your Pages project under **Settings -> Functions -> KV Namespace Bindings** as `STUDIO_KV`.
5. Add these Environment Variables under **Settings -> Environment Variables** (Secret):
   - `ADMIN_PASS_HASH`: SHA-256 hex of your strong admin password
   - `SESSION_SECRET`: 64-character random hex string
   - `WEB3FORMS_KEY`: Free key from web3forms.com so inquiries land in your Gmail
6. For 1–3 MB looping mini-previews, upload them to a free **Cloudflare R2** bucket (10 GB/mo free, zero egress) and paste the R2 URL + your Full HD Google Drive link inside the Studio Vault (`Shift + Alt + I` or triple-click the footer `©`).

## Security Controls Included
- No `/admin` route; hidden Studio Vault entry + server-verified HttpOnly HMAC cookie.
- Zero API keys or password hashes exposed in browser JS.
- IP-based KV rate limiting (5 login attempts / 15 min) + constant-time hash comparison.
- Strict XSS sanitization (`escapeHtml` + server tag stripping) & `https://` URL allowlist.
- Magic-byte image verification for logo uploads (blocks spoofed non-images).
- `.gitignore` pre-configured to keep `.env` and `.dev.vars` out of Git.
