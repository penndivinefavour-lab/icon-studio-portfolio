// Server-validated inquiry endpoint: prevents price tampering & keeps Web3Forms key off the browser
function safeLink(val) {
  if (!val) return "Pending";
  try {
    const u = new URL(String(val).trim());
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : "Pending";
  } catch {
    return "Pending";
  }
}

export async function onRequestPost({ request, env }) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const rlKey = `rl_inq_${ip}`;

  if (env.STUDIO_KV) {
    const count = Number((await env.STUDIO_KV.get(rlKey)) || "0");
    if (count >= 5) {
      return new Response(JSON.stringify({ error: "Rate limit reached. Try again later." }), {
        status: 429,
        headers: { "Content-Type": "application/json" }
      });
    }
    await env.STUDIO_KV.put(rlKey, String(count + 1), { expirationTtl: 3600 });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ error: "Invalid JSON" }), {
      status: 400,
      headers: { "Content-Type": "application/json" }
    });
  }

  const name = String(body.name || "").replace(/[<>]/g, "").trim().slice(0, 80);
  const email = String(body.email || "").trim().slice(0, 120);
  const tier = String(body.tier || "").replace(/[<>]/g, "").trim().slice(0, 80);
  const notes = String(body.notes || "").replace(/[<>]/g, "").trim().slice(0, 1200);
  const link = safeLink(body.link);

  if (!name || !email.includes("@") || !notes) {
    return new Response(JSON.stringify({ error: "Missing required fields." }), {
      status: 400,
      headers: { "Content-Type": "application/json" }
    });
  }

  let emailed = false;
  if (env.WEB3FORMS_KEY) {
    const res = await fetch("https://api.web3forms.com/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        access_key: env.WEB3FORMS_KEY,
        subject: `New ICON Studio Brief: ${tier} — ${name}`,
        from_name: name,
        email,
        message: `Tier: ${tier}\nFootage: ${link}\n\n${notes}`
      })
    });
    emailed = res.ok;
  }

  return new Response(JSON.stringify({ ok: true, emailed }), {
    status: 200,
    headers: { "Content-Type": "application/json" }
  });
}
