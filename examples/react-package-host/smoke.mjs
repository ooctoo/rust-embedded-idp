import assert from "node:assert/strict";
import { readFile, realpath } from "node:fs/promises";
import { sep } from "node:path";
import { fileURLToPath } from "node:url";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { EmbeddedAuth, EmbeddedIdentityClient } from "@embedded-idp/react";
import { ManagementClient, TenantMemberActions, TenantMemberDirectory } from "@embedded-idp/react/admin";

const modules = await realpath(new URL("./node_modules", import.meta.url));
for (const name of ["@embedded-idp/react", "@embedded-idp/react/admin", "react", "react-dom/server"]) {
  const file = await realpath(fileURLToPath(import.meta.resolve(name)));
  assert.ok(file.startsWith(modules + sep), `${name} must resolve inside the independent host`);
}
for (const name of ["@embedded-idp/react/style.css", "@embedded-idp/react/admin/style.css"]) {
  assert.ok((await readFile(new URL(import.meta.resolve(name)), "utf8")).trim().length > 0);
}
assert.match(renderToStaticMarkup(createElement(EmbeddedAuth, {
  client: new EmbeddedIdentityClient("/product"), language: "en-US",
})), /<section[^>]+lang="en-US"/);
assert.equal(typeof TenantMemberActions, "function");
// An anonymous consumer can mount the widget, but receives no member rows.
const directory = renderToStaticMarkup(createElement(TenantMemberDirectory, {
  client: new ManagementClient("/api"), tenant: "product-a",
}));
assert.doesNotMatch(directory, /<table[ >]/);
console.log("PASS installed React package: entry points, style sheets and host React render");
