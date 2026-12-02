// Tiny target for end-to-end checks: a notes API with an ownership bug (GET /notes/:id has no owner check).
const http = require("node:http");
const notes = { 1: { owner: "alice", text: "alice's private note" }, 2: { owner: "bob", text: "bob's private note" } };
const users = { "token-alice": "alice", "token-bob": "bob" };
http.createServer((req, res) => {
  const user = users[(req.headers.authorization || "").replace("Bearer ", "")];
  const m = /^\/notes\/(\d+)$/.exec(req.url);
  res.setHeader("content-type", "application/json");
  if (!user) { res.statusCode = 401; return res.end('{"error":"login required"}'); }
  if (req.url === "/notes") return res.end(JSON.stringify(Object.entries(notes).filter(([, n]) => n.owner === user).map(([id, n]) => ({ id, ...n }))));
  if (m && req.method === "GET") { const n = notes[m[1]]; return n ? res.end(JSON.stringify(n)) : (res.statusCode = 404, res.end("{}")); }
  res.statusCode = 404; res.end("{}");
}).listen(Number(process.argv[2]), "127.0.0.1");
