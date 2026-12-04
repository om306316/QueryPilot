import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, it } from "vitest";

it("allows only the actual early theme script through the Nginx CSP", () => {
  const html = readFileSync(resolve("index.html"), "utf8");
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  expect(script).toBeDefined();
  const normalized = script!.replace(/\r\n?/g, "\n");
  const hash = createHash("sha256").update(normalized).digest("base64");
  const nginx = readFileSync(resolve("../infrastructure/docker/nginx.conf"), "utf8");
  expect(nginx).toContain(`'sha256-${hash}'`);
  expect(nginx).not.toContain("script-src 'self' 'unsafe-inline'");
});
