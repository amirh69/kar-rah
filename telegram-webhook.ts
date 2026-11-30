// تابع Edge Function با نام tg-webhook (تیک Verify JWT را بردارید)
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

Deno.serve(async (req) => {
  try {
    const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    const { data: cfg } = await sb.from("tg_config").select("token,secret").eq("id", 1).single();
    if (!cfg || !cfg.token) return new Response("ok");
    if (req.headers.get("x-telegram-bot-api-secret-token") !== cfg.secret) return new Response("no", { status: 401 });
    const upd = await req.json();
    const m = upd?.message;
    if (!m?.text) return new Response("ok");
    const reply = (text: string) =>
      fetch(`https://api.telegram.org/bot${cfg.token}/sendMessage`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: m.chat.id, text }),
      });
    const match = /^\/start\s+([a-f0-9]{10,64})$/i.exec(m.text.trim());
    if (!match) { await reply("برای اتصال، از داخل برنامهٔ کارراه دکمهٔ «اتصال تلگرام» را بزنید."); return new Response("ok"); }
    const { data } = await sb.from("tg_links").update({ chat_id: m.chat.id, code: null }).eq("code", match[1]).select("user_id");
    await reply(data && data.length ? "وصل شد ✅ از این به بعد وظیفه‌ها و پیام‌ها را اینجا هم می‌گیرید." : "این کد معتبر نیست. دوباره از داخل برنامه دکمهٔ اتصال را بزنید.");
  } catch (_e) { /* ignore */ }
  return new Response("ok");
});
