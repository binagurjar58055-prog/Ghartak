const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      try {
        // Probe the actual Durable Object binding instead of only
        // reporting that it exists in Wrangler configuration.
        const id = env.ORDER_COORDINATOR.idFromName("ghartak-health-check");
        const coordinator = env.ORDER_COORDINATOR.get(id);
        const response = await coordinator.fetch("https://coordinator/health");
        const result = await response.json();

        return json({
          ok: response.ok && result.ok === true,
          service: "GharTak backend",
          stage: "durable-object-foundation",
          orderCoordinatorConfigured: true,
          coordinator: result,
          orderDispatchEnabled: false
        }, response.ok ? 200 : 503);
      } catch {
        return json({
          ok: false,
          service: "GharTak backend",
          stage: "durable-object-foundation",
          orderCoordinatorConfigured: true,
          orderDispatchEnabled: false,
          error: "Durable Object health check failed"
        }, 503);
      }
    }

    return json({
      ok: false,
      error: "Endpoint not configured"
    }, 404);
  }
};

// Durable Object foundation. This verifies persistent SQLite storage;
// live order routing and timers remain disabled until auth and data
// authorization are implemented.
export class OrderCoordinator {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    if (request.method === "GET" && new URL(request.url).pathname === "/health") {
      try {
        this.ctx.storage.sql.exec(
          "CREATE TABLE IF NOT EXISTS coordinator_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        );
        this.ctx.storage.sql.exec(
          "INSERT INTO coordinator_meta (key, value) VALUES ('schema', 'v1') ON CONFLICT(key) DO UPDATE SET value = excluded.value"
        );
        const rows = this.ctx.storage.sql
          .exec("SELECT value FROM coordinator_meta WHERE key = 'schema'")
          .toArray();

        return json({
          ok: rows.length === 1 && rows[0].value === "v1",
          service: "GharTak order coordinator",
          stage: "sqlite-storage-ready",
          storage: "sqlite",
          timersEnabled: false
        });
      } catch {
        return json({
          ok: false,
          service: "GharTak order coordinator",
          stage: "sqlite-storage-error",
          timersEnabled: false
        }, 503);
      }
    }

    return json({ ok: false, error: "Coordinator endpoint not configured" }, 404);
  }
}
