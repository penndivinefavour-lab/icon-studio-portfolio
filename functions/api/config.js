// Public read-only endpoint: serves sanitized site config from Cloudflare KV
export async function onRequestGet({ env }) {
  const raw = await env.STUDIO_KV.get("site_config");
  if (!raw) {
    return new Response(JSON.stringify({ initialized: false }), {
      status: 200,
      headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=30" }
    });
  }
  return new Response(raw, {
    status: 200,
    headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=30" }
  });
}
