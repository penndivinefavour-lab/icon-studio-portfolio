// Hardened login: IP rate-limiting (5 attempts / 15m), SHA-256 check, HttpOnly HMAC cookie
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualStr(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function signSession(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const hex = [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
  return `${payload}.${hex}`;
}

export async function onRequestPost({ request, env }) {
  const configuredPass = typeof env.ADMIN_PASS_HASH === "string" ? env.ADMIN_PASS_HASH.trim() : "";
  const sessionSecret = typeof env.SESSION_SECRET === "string" ? env.SESSION_SECRET.trim() : "";

  if (!configuredPass || !sessionSecret) {
    return new Response(
      JSON.stringify({
        error: "Vault secrets not configured yet. Add ADMIN_PASS_HASH and SESSION_SECRET under Cloudflare Worker Settings -> Variables and Secrets."
      }),
      { status: 503, headers: { "Content-Type": "application/json" } }
    );
  }

  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const rlKey = `rl_login_${ip}`;
  const attempts = env.STUDIO_KV ? Number((await env.STUDIO_KV.get(rlKey)) || "0") : 0;
  if (attempts >= 5) {
    return new Response(JSON.stringify({ error: "Too many attempts. Try again in 15 minutes." }), {
      status: 429,
      headers: { "Content-Type": "application/json" }
    });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: "Bad request" }), {
      status: 400,
      headers: { "Content-Type": "application/json" }
    });
  }

  const pass = typeof body.passcode === "string" ? body.passcode : "";
  const inputHash = await sha256Hex(pass);
  const expectedHash = /^[0-9a-f]{64}$/i.test(configuredPass)
    ? configuredPass.toLowerCase()
    : await sha256Hex(configuredPass);

  if (!timingSafeEqualStr(inputHash, expectedHash)) {
    if (env.STUDIO_KV) {
      await env.STUDIO_KV.put(rlKey, String(attempts + 1), { expirationTtl: 900 });
    }
    return new Response(JSON.stringify({ error: "Invalid credentials." }), {
      status: 401,
      headers: { "Content-Type": "application/json" }
    });
  }

  if (env.STUDIO_KV) {
    await env.STUDIO_KV.delete(rlKey);
  }

  const exp = Date.now() + 1000 * 60 * 60 * 12; // 12h session
  const token = await signSession(`owner:${exp}`, sessionSecret);
  const isHttps = new URL(request.url).protocol === "https:";
  const secureFlag = isHttps ? " Secure;" : "";

  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": `icon_vault=${token}; HttpOnly;${secureFlag} SameSite=Strict; Path=/api/vault; Max-Age=43200`
    }
  });
}
