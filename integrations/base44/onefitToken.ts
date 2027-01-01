// Base44 backend function "onefitToken". Secret needed: ONEFIT_SHARED_SECRET,
// the same value as on the ONEFit server.
import { createClientFromRequest } from "npm:@base44/sdk";

const b64url = (text: string) => btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

Deno.serve(async (req) => {
  const user = await createClientFromRequest(req).auth.me().catch(() => null);
  if (!user) return Response.json({ error: "Sign in first" }, { status: 401 });

  const payload = b64url(JSON.stringify({ sub: user.id, exp: Math.floor(Date.now() / 1000) + 12 * 3600 }));
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(Deno.env.get("ONEFIT_SHARED_SECRET")),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  const hex = Array.from(signature, (b) => b.toString(16).padStart(2, "0")).join("");
  return Response.json({ token: `${payload}.${hex}` });
});
