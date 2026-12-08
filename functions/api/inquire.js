// Server-validated inquiry endpoint: prevents price tampering & keeps Web3Forms key off the browser
export async function onRequestPost({ request, env }) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const rlKey = `rl_inq_${ip}`;
  const count = Number((await env.STUDIO_KV.get(rlKey)) || "0");
  if (count >= 5) {
    return new Response(JSON.stringify({ error: "Rate limit reached. Try again later." }), { status: 429 });
  }

  let body;
  try { body = await request.json(); } catch { return new Response("Invalid JSON", { status: 400 }); }
  const name = String(body.name || "").replace(/[<>]/g, "").trim().slice(0, 80);
  const email = String(body.email || "").trim().slice(0, 120);
  const tier = String(body.tier || "").replace(/[<>]/g, "").trim().slice(0, 80);
  const notes = String(body.notes || "").replace(/[<>]/g, "").trim().slice(0, 1200);

  if (!name || !email.includes("@") || !notes) {
    return new Response(JSON.stringify({ error: "Missing required fields." }), { status: 400 });
  }

  await env.STUDIO_KV.put(rlKey, String(count + 1), { expirationTtl: 3600 });

  if (env.WEB3FORMS_KEY) {
    await fetch("https://api.web3forms.com/submit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        access_key: env.WEB3FORMS_KEY,
        subject: `New ICON Studio Brief: ${tier} — ${name}`,
        from_name: name,
        email,
        message: `Tier: ${tier}\nFootage: ${body.link || "Pending"}\n\n${notes}`
      })
    });
  }

  return new Response(JSON.stringify({ ok: true }), {
    status: 200, headers: { "Content-Type": "application/json" }
  });
}
