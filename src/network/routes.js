"use strict";

// HTTP routes for the network & firewall monitor. Reading needs a normal sign-in or token. Changing
// settings, scanning and dismissing need the account owner or the admin token (see createGuards).
// A scan reads system state, so it has its own strict limit on top of the baseline one.

const { httpError } = require("../shield/config");
const { createGuards } = require("../shield/routes");

function registerNetworkRoutes(app, { network, isAllowedOrigin }) {
  const { requireMutation, handle } = createGuards(isAllowedOrigin);

  app.get("/api/network", handle(async (_req, res) => res.json(await network.status())));

  app.patch(
    "/api/network/settings",
    handle(async (req, res) => {
      const caller = requireMutation(req);
      res.json(await network.updateSettings(req.body || {}, { callerLabel: caller.label }));
    })
  );

  app.post(
    "/api/network/scan",
    handle(async (req, res) => {
      const caller = requireMutation(req);
      res.json(await network.scan({ callerKey: caller.key, callerLabel: caller.label }));
    })
  );

  app.post(
    "/api/network/alerts/:id/dismiss",
    handle(async (req, res) => {
      const caller = requireMutation(req);
      const id = String(req.params.id || "");
      if (!id || id.length > 64) throw httpError("Not found.", 404);

      res.json(await network.dismiss(id, { callerLabel: caller.label }));
    })
  );
}

module.exports = { registerNetworkRoutes };
