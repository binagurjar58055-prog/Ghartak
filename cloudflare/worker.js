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
        stage: "foundation",
        orderDispatchEnabled: false
      });
    }

    return json({
      ok: false,
      error: "Endpoint not configured"
    }, 404);
  }
};
