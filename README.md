# ICON Studio — Hardened Cloudflare Workers + Static Assets + Live KV CMS

> **Note on Cloudflare Deployment:** Do **not** use the manual drag-and-drop *"Upload and deploy"* screen (which does not support `wrangler.toml` + server API routes). Instead, deploy via **GitHub Git Integration** (`npx wrangler deploy`) using the steps below.

## Free Deployment via GitHub (3 Minutes)
1. In Cloudflare Dashboard → **Compute (Workers & Pages)** → **Create application** → **Import a repository** (Continue with GitHub) and select `icon-studio-portfolio`.
2. Keep Cloudflare's defaults:
   - **Production branch:** `main`
   - **Build command:** *(leave empty)*
   - **Deploy command:** `npx wrangler deploy`
3. Click **Save and Deploy**.
   - Wrangler v4 automatically deploys `public/` on Cloudflare's free Static Assets edge, deploys the `/api/*` Worker (`src/worker.js`), and auto-provisions the `STUDIO_KV` KV namespace binding (or you can manually bind a KV namespace named `STUDIO_KV` under **Settings → Bindings**).
4. Under your deployed Worker → **Settings → Variables and Secrets → Add**, add these **Secrets**:
   - `ADMIN_PASS_HASH`: Either a 64-character SHA-256 hex of your strong admin password (or your strong password stored directly as an encrypted Cloudflare Secret)
   - `SESSION_SECRET`: Random secret string (e.g. `openssl rand -hex 32`)
   - `WEB3FORMS_KEY` *(optional)*: Free key from [web3forms.com](https://web3forms.com) so booking inquiries email directly to your inbox
5. For 1–3 MB looping mini-previews, upload them to a free **Cloudflare R2** bucket (10 GB/mo free, zero egress) and paste the R2 URL + your Full HD Google Drive link inside the Studio Vault (`Shift + Alt + I` or triple-click the footer `©`).

## Security Controls Included
- No `/admin` route; hidden Studio Vault entry + server-verified `HttpOnly; SameSite=Strict` HMAC session cookie.
- Zero API keys, passcodes, or password hashes exposed in browser JS.
- IP-based KV rate limiting (5 login attempts / 15 min) + constant-time SHA-256 hash comparison.
- Strict XSS sanitization (`esc()` + server tag stripping) & `https://` URL allowlist across all CMS sections.
- Magic-byte image verification for logo uploads (blocks spoofed non-images).
- `.gitignore` pre-configured to keep `.env` and `.dev.vars` out of Git.
