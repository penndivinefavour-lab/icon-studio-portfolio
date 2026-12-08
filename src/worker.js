import { onRequestGet as getPublicConfig } from "../functions/api/config.js";
import { onRequestPost as postInquiry } from "../functions/api/inquire.js";
import { onRequestPost as postVaultLogin } from "../functions/api/vault/login.js";
import {
  onRequestGet as getVaultSession,
  onRequestPut as putVaultConfig
} from "../functions/api/vault/config.js";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();
    const context = { request, env, ctx };

    if (path === "/api/config") {
      if (method === "GET") return getPublicConfig(context);
      return new Response(JSON.stringify({ error: "Method not allowed" }), {
        status: 405,
        headers: { "Content-Type": "application/json", "Allow": "GET" }
      });
    }

    if (path === "/api/inquire") {
      if (method === "POST") return postInquiry(context);
      return new Response(JSON.stringify({ error: "Method not allowed" }), {
        status: 405,
        headers: { "Content-Type": "application/json", "Allow": "POST" }
      });
    }

    if (path === "/api/vault/login") {
      if (method === "POST") return postVaultLogin(context);
      return new Response(JSON.stringify({ error: "Method not allowed" }), {
        status: 405,
        headers: { "Content-Type": "application/json", "Allow": "POST" }
      });
    }

    if (path === "/api/vault/config") {
      if (method === "GET") return getVaultSession(context);
      if (method === "PUT") return putVaultConfig(context);
      return new Response(JSON.stringify({ error: "Method not allowed" }), {
        status: 405,
        headers: { "Content-Type": "application/json", "Allow": "GET, PUT" }
      });
    }

    if (path === "/api" || path.startsWith("/api/")) {
      return new Response(JSON.stringify({ error: "Not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" }
      });
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("Not found", { status: 404 });
  }
};
