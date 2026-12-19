const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return json({
        ok: true,
        service: "GharTak backend",
        stage: "durable-object-foundation",
        orderCoordinatorConfigured: true,
        orderDispatchEnabled: false
      });
    }

    return json({
      ok: false,
      error: "Endpoint not configured"
    }, 404);
  }
};

// Durable Object foundation for persistent order timers.
// It is intentionally not connected to live orders until the
// Firebase authentication and shop-eligibility rules are implemented.
export class OrderCoordinator {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    if (request.method === "GET" && new URL(request.url).pathname === "/health") {
      return json({
        ok: true,
        service: "GharTak order coordinator",
        stage: "foundation",
        timersEnabled: false
      });
    }

    return json({ ok: false, error: "Coordinator endpoint not configured" }, 404);
  }
}
