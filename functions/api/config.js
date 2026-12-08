// Public read-only endpoint: serves sanitized site config from Cloudflare KV
export async function onRequestGet({ env }) {
  if (!env.STUDIO_KV) {
    return new Response(JSON.stringify({ initialized: false, kvBound: false }), {
      status: 200,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
    });
  }

  const raw = await env.STUDIO_KV.get("site_config");
  if (!raw) {
    return new Response(JSON.stringify({ initialized: false, kvBound: true }), {
      status: 200,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
    });
  }

  return new Response(raw, {
    status: 200,
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=10" }
  });
}
