// Cloudflare Worker for openbao.j4k4.dev: turns https://openbao.j4k4.dev/<action>?… into openbao://<action>?…
// and serves the apple-app-site-association file for universal links. It stores and logs nothing.
const ACTIONS = new Set(["open", "write", "delete"]);
const AASA = {
  applinks: {
    details: [
      {
        appIDs: ["5UY97HW88N.dev.j4k4.openbao"],
        components: [...ACTIONS].map((a) => ({ "/": `/${a}` })),
      },
    ],
  },
};

const esc = (s) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export default {
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/.well-known/apple-app-site-association" || url.pathname === "/apple-app-site-association") {
      return Response.json(AASA, { headers: { "cache-control": "max-age=3600" } });
    }
    const action = url.pathname.replace(/^\/|\/$/g, "");
    if (!ACTIONS.has(action)) return new Response("Not found", { status: 404 });
    const link = `openbao://${action}${url.search}`;
    const label = { open: "Open in OpenBao", write: "Enter in OpenBao", delete: "Review delete in OpenBao" }[action];
    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
<title>OpenBao</title><style>
:root{color-scheme:light dark;font-family:-apple-system,system-ui,sans-serif}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f2f2f7;color:#1c1c1e}
@media (prefers-color-scheme:dark){body{background:#000;color:#f2f2f7}}
main{max-width:22rem;padding:1.5rem;text-align:center}
a.b{display:block;padding:.9rem 1rem;border-radius:12px;background:#2a9d8f;color:#fff;font-weight:600;text-decoration:none;font-size:1.05rem}
p{color:#6e6e73;font-size:.9rem;word-break:break-all}</style></head>
<body><main><h1>OpenBao</h1><a class="b" href="${esc(link)}">${label}</a>
<p>${esc(action)} · ${esc(url.searchParams.get("path") ?? "")}</p>
<p>Needs the OpenBao app on this iPhone.</p></main>
<script>location.href=${JSON.stringify(link).replace(/</g, "\\u003c")}</script></body></html>`;
    return new Response(html, {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" },
    });
  },
};
