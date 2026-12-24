// Replaced in S7 by the outbox worker. Serves /health so the skeleton can run under Nook.
const port = Number(process.env.NOOK_URL ? process.env.PORT : (process.env.WORKER_PORT ?? "8081"));
const hostname = process.env.NOOK_URL ? (process.env.HOST ?? "127.0.0.1") : (process.env.WORKER_HOST ?? "0.0.0.0");
const server = Bun.serve({
  hostname,
  port,
  fetch: request =>
    new URL(request.url).pathname === "/health"
      ? Response.json({ status: "ok" })
      : new Response("Not found", { status: 404 }),
});
console.info(JSON.stringify({ level: "info", service: "worker", event: "server.started", port: server.port }));
