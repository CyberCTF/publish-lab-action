"use strict";
// Loaded with `node --require` in the tests: stands in for the network. The token request gets a
// token, the GraphQL call is recorded to $PUBLISH_CAPTURE and answered as a successful publish.
const fs = require("fs");
globalThis.fetch = async (url, init) => {
  const ok = (body) => ({ ok: true, status: 200, json: async () => body });
  if (String(url).endsWith("/graphql")) {
    fs.writeFileSync(process.env.PUBLISH_CAPTURE, init.body);
    return ok({ data: { publishLab: { labId: "lab-1", state: "DRAFT" } } });
  }
  return ok({ access_token: "header.e30.sig" });
};
