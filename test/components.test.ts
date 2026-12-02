import assert from "node:assert/strict";
import { test } from "node:test";
import { LocatorError, parseComponent } from "../src/core/components.ts";

const ctx = { cwd: "/work/app" };

test("web locators", () => {
	assert.equal(parseComponent("web.origin", "Example.com", ctx).naturalKey, "https://example.com:443");
	const ep = parseComponent("web.endpoint", "post http://api.example.com/v1/users/3f2a1b4c-1111-2222-3333-444455556666/keys?x#y", ctx);
	assert.equal(ep.naturalKey, "POST http://api.example.com:80/v1/users/{id}/keys");
	assert.equal(ep.parent?.kind, "web.origin");
	assert.equal(parseComponent("web.endpoint", "GET https://a.io/items/:itemId", ctx).naturalKey, "GET https://a.io:443/items/{itemId}");
	const p = parseComponent("web.parameter", "GET https://a.io/search#query:q", ctx);
	assert.equal(p.naturalKey, "GET https://a.io:443/search#query:q");
	assert.throws(() => parseComponent("web.parameter", "GET https://a.io/search#nowhere:q", ctx), LocatorError);
});

test("code locators resolve against the working directory", () => {
	const f = parseComponent("code.function", "./src/auth/session.ts#SessionStore.issueToken", ctx);
	assert.equal(f.naturalKey, "repo:/work/app:src/auth/session.ts#SessionStore.issueToken");
	assert.equal(parseComponent("code.file", "/work/app/src/a.ts", ctx).naturalKey, "repo:/work/app:src/a.ts");
	assert.equal(parseComponent("code.file", "/elsewhere/x.ts", ctx).naturalKey, "file:/elsewhere/x.ts");
	assert.equal(parseComponent("code.dependency", "npm:jsonwebtoken@9.0.2", ctx).naturalKey, "dep:npm:jsonwebtoken@9.0.2");
	assert.equal(parseComponent("code.repository", "https://github.com/Org/Repo.git", ctx).naturalKey, "repo:https://github.com/org/repo");
});

test("mobile and binary locators", () => {
	const c = parseComponent("mobile.component", "android:com.example.app:activity:.LoginActivity", ctx);
	assert.equal(c.naturalKey, "app:android:com.example.app:activity:.LoginActivity");
	assert.equal(c.parent?.locator, "android:com.example.app");
	assert.throws(() => parseComponent("mobile.app", "windows:foo", ctx), LocatorError);
	const fn = parseComponent("binary.function", "sha256:" + "a".repeat(64) + "@0x401A20", ctx);
	assert.equal(fn.naturalKey, `sha256:${"a".repeat(64)}#0x401a20`);
	assert.equal(parseComponent("binary.file", "/nonexistent/lib.so", ctx).naturalKey, "path:/nonexistent/lib.so");
});

test("path-only endpoints use the parent origin or a placeholder", () => {
	assert.equal(parseComponent("web.endpoint", "GET /orders/:id", ctx).naturalKey, "GET app://unspecified/orders/{id}");
	assert.equal(
		parseComponent("web.endpoint", "DELETE /orders/42", { ...ctx, parentKind: "web.origin", parentKey: "https://api.example.com:443" }).naturalKey,
		"DELETE https://api.example.com:443/orders/{id}",
	);
	assert.equal(parseComponent("web.parameter", "GET /search#query:q", ctx).naturalKey, "GET app://unspecified/search#query:q");
});
