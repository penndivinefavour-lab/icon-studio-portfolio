// Authenticated write endpoint: verifies HttpOnly HMAC cookie & sanitizes all fields before KV write
function timingSafeEqualStr(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyCookie(request, secret) {
  const cleanSecret = typeof secret === "string" ? secret.trim() : "";
  if (!cleanSecret) return false;
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)icon_vault=([^;]+)/);
  if (!match) return false;
  const [payload, sigHex] = match[1].split(".");
  if (!payload || !sigHex) return false;
  const [role, expStr] = payload.split(":");
  if (role !== "owner" || Date.now() > Number(expStr)) return false;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(cleanSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const expected = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const expectedHex = [...new Uint8Array(expected)].map(b => b.toString(16).padStart(2, "0")).join("");
  return timingSafeEqualStr(expectedHex, sigHex);
}

function stripTags(val, max = 300) {
  return String(val == null ? "" : val).replace(/[<>]/g, "").trim().slice(0, max);
}

function safeHttps(val) {
  if (!val) return "";
  try {
    const u = new URL(String(val).trim());
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : "";
  } catch {
    return "";
  }
}

function safeLogoUrl(val) {
  if (!val) return "";
  const str = String(val).trim();
  if (/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(str) && str.length <= 3_000_000) {
    return str;
  }
  return safeHttps(str);
}

export async function onRequestGet({ request, env }) {
  const authenticated = await verifyCookie(request, env.SESSION_SECRET);
  return new Response(
    JSON.stringify({
      authenticated,
      kvBound: Boolean(env.STUDIO_KV)
    }),
    {
      status: authenticated ? 200 : 401,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
    }
  );
}

export async function onRequestPut({ request, env }) {
  if (!(await verifyCookie(request, env.SESSION_SECRET))) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), {
      status: 401,
      headers: { "Content-Type": "application/json" }
    });
  }

  if (!env.STUDIO_KV) {
    return new Response(
      JSON.stringify({
        error: "STUDIO_KV namespace is not bound yet. Bind a KV namespace named STUDIO_KV under Cloudflare Worker Settings -> Bindings."
      }),
      { status: 503, headers: { "Content-Type": "application/json" } }
    );
  }

  let data;
  try {
    data = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: "Invalid JSON" }), {
      status: 400,
      headers: { "Content-Type": "application/json" }
    });
  }

  if (!data || !data.brand || !Array.isArray(data.projects) || !Array.isArray(data.pricing)) {
    return new Response(JSON.stringify({ error: "Invalid config schema" }), {
      status: 400,
      headers: { "Content-Type": "application/json" }
    });
  }

  // Server-side sanitization against XSS & malicious URLs across all CMS sections
  const sanitized = {
    brand: {
      name: stripTags(data.brand.name, 40),
      suffix: stripTags(data.brand.suffix, 30),
      logoUrl: safeLogoUrl(data.brand.logoUrl),
      navCta: stripTags(data.brand.navCta, 40),
      eyebrow: stripTags(data.brand.eyebrow, 80),
      availability: stripTags(data.brand.availability, 80),
      heroMain: stripTags(data.brand.heroMain, 120),
      heroAccent: stripTags(data.brand.heroAccent, 60),
      heroSub: stripTags(data.brand.heroSub, 300),
      primaryCta: stripTags(data.brand.primaryCta, 50),
      secondaryCta: stripTags(data.brand.secondaryCta, 50)
    },
    sections: data.sections && typeof data.sections === "object"
      ? Object.fromEntries(
          Object.entries(data.sections).slice(0, 20).map(([k, v]) => [stripTags(k, 40), stripTags(v, 300)])
        )
      : {},
    contact: data.contact && typeof data.contact === "object"
      ? {
          email: stripTags(data.contact.email, 120),
          whatsapp: stripTags(data.contact.whatsapp, 40),
          delivery: stripTags(data.contact.delivery, 80),
          timezone: stripTags(data.contact.timezone, 80),
          footerYear: stripTags(data.contact.footerYear, 20),
          footerTagline: stripTags(data.contact.footerTagline, 140)
        }
      : {},
    capabilities: Array.isArray(data.capabilities)
      ? data.capabilities.slice(0, 20).map(c => ({
          title: stripTags(c?.title, 80),
          desc: stripTags(c?.desc, 240),
          spec: stripTags(c?.spec, 40)
        }))
      : [],
    pricing: data.pricing.slice(0, 10).map(t => ({
      name: stripTags(t?.name, 60),
      badge: stripTags(t?.badge, 40),
      featured: Boolean(t?.featured),
      singlePrice: stripTags(t?.singlePrice, 30),
      singleUnit: stripTags(t?.singleUnit, 30),
      retainerPrice: stripTags(t?.retainerPrice, 30),
      retainerUnit: stripTags(t?.retainerUnit, 30),
      singleFeatures: Array.isArray(t?.singleFeatures)
        ? t.singleFeatures.slice(0, 12).map(f => stripTags(f, 120))
        : [],
      retainerFeatures: Array.isArray(t?.retainerFeatures)
        ? t.retainerFeatures.slice(0, 12).map(f => stripTags(f, 120))
        : []
    })),
    projects: data.projects.slice(0, 30).map(p => ({
      id: stripTags(p?.id, 40) || `p-${Date.now()}`,
      title: stripTags(p?.title, 100),
      category: stripTags(p?.category, 40),
      duration: stripTags(p?.duration, 20),
      coverKey: stripTags(p?.coverKey, 40),
      previewUrl: safeHttps(p?.previewUrl),
      driveUrl: safeHttps(p?.driveUrl),
      beforeUrl: safeHttps(p?.beforeUrl),
      caption: stripTags(p?.caption, 200),
      beforeNote: stripTags(p?.beforeNote, 160),
      afterNote: stripTags(p?.afterNote, 160),
      published: Boolean(p?.published)
    }))
  };

  await env.STUDIO_KV.put("site_config", JSON.stringify(sanitized));
  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { "Content-Type": "application/json" }
  });
}
