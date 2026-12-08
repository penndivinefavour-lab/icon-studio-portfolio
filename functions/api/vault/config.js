// Authenticated write endpoint: verifies HttpOnly HMAC cookie & sanitizes all fields before KV write
async function verifyCookie(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/icon_vault=([^;]+)/);
  if (!match) return false;
  const [payload, sigHex] = match[1].split(".");
  if (!payload || !sigHex) return false;
  const [role, expStr] = payload.split(":");
  if (role !== "owner" || Date.now() > Number(expStr)) return false;

  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const expected = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const expectedHex = [...new Uint8Array(expected)].map(b => b.toString(16).padStart(2, "0")).join("");
  return expectedHex === sigHex;
}

function stripTags(val, max = 300) {
  return String(val || "").replace(/[<>]/g, "").trim().slice(0, max);
}

function safeHttps(val) {
  if (!val) return "";
  try {
    const u = new URL(String(val).trim());
    return (u.protocol === "https:" || u.protocol === "http:") ? u.href : "";
  } catch { return ""; }
}

export async function onRequestPut({ request, env }) {
  if (!(await verifyCookie(request, env.SESSION_SECRET))) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), { status: 401 });
  }
  let data;
  try { data = await request.json(); } catch { return new Response("Invalid JSON", { status: 400 }); }
  if (!data || !data.brand || !Array.isArray(data.projects) || !Array.isArray(data.pricing)) {
    return new Response(JSON.stringify({ error: "Invalid config schema" }), { status: 400 });
  }

  // Server-side sanitization against XSS & malicious URLs
  data.brand.name = stripTags(data.brand.name, 40);
  data.brand.suffix = stripTags(data.brand.suffix, 30);
  data.brand.heroMain = stripTags(data.brand.heroMain, 120);
  data.brand.heroAccent = stripTags(data.brand.heroAccent, 60);
  data.brand.heroSub = stripTags(data.brand.heroSub, 300);
  data.projects = data.projects.slice(0, 30).map(p => ({
    ...p,
    title: stripTags(p.title, 100),
    caption: stripTags(p.caption, 200),
    beforeNote: stripTags(p.beforeNote, 160),
    afterNote: stripTags(p.afterNote, 160),
    previewUrl: safeHttps(p.previewUrl),
    driveUrl: safeHttps(p.driveUrl),
    beforeUrl: safeHttps(p.beforeUrl)
  }));

  await env.STUDIO_KV.put("site_config", JSON.stringify(data));
  return new Response(JSON.stringify({ ok: true }), {
    status: 200, headers: { "Content-Type": "application/json" }
  });
}
