// Build the web UI page into dist/web (docs/web-ui/ARCHITECTURE.md §7.3): one script, one style
// sheet, the fonts, and a manifest.json that lists every file the server may send.
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist", "web");
rm(out);
mkdirSync(out, { recursive: true });

function rm(dir) {
	rmSync(dir, { recursive: true, force: true });
}

const result = await build({
	absWorkingDir: root,
	entryPoints: { app: "web/src/main.tsx", styles: "web/styles/main.css" },
	bundle: true,
	minify: true,
	format: "esm",
	target: ["chrome115", "firefox115", "safari16"],
	jsx: "automatic",
	jsxImportSource: "preact",
	loader: { ".woff2": "file" },
	entryNames: "[name].[hash]",
	assetNames: "fonts/[name].[hash]",
	outdir: out,
	metafile: true,
	legalComments: "eof",
	logLevel: "warning",
});

const hashed = (src, dest) => {
	const body = readFileSync(src);
	const name = `${basename(dest, extname(dest))}.${createHash("sha256").update(body).digest("hex").slice(0, 8).toUpperCase()}${extname(dest)}`;
	writeFileSync(join(out, name), body);
	return name;
};
const favicon = hashed(join(root, "web", "assets", "favicon.svg"), "favicon.svg");

const outputs = Object.keys(result.metafile.outputs).map((p) => relative(out, join(root, p)));
const js = outputs.find((p) => p.startsWith("app.") && p.endsWith(".js"));
const css = outputs.find((p) => p.startsWith("styles.") && p.endsWith(".css"));
const fonts = outputs.filter((p) => p.startsWith("fonts/"));
const preload = fonts
	.filter((f) => /^fonts\/(InstrumentSans|SchibstedGrotesk|RobotoMono|DepartureMono|OpenMono-Bold)\./.test(f))
	.map((f) => `<link rel="preload" href="/${f}" as="font" type="font/woff2" crossorigin>`)
	.join("");
writeFileSync(
	join(out, "index.html"),
	`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>OpenCode Security</title><link rel="icon" href="/${favicon}" type="image/svg+xml">${preload}<link rel="stylesheet" href="/${css}"><script type="module" src="/${js}"></script></head><body><div id="app"></div></body></html>\n`,
);

mkdirSync(join(out, "licenses"), { recursive: true });
for (const f of readdirSync(join(root, "web", "assets", "licenses"))) copyFileSync(join(root, "web", "assets", "licenses", f), join(out, "licenses", f));

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8" };
const files = {};
const walk = (dir) => {
	for (const e of readdirSync(dir, { withFileTypes: true })) {
		const p = join(dir, e.name);
		if (e.isDirectory()) walk(p);
		else if (e.name !== "manifest.json" && !e.name.endsWith(".map")) {
			const rel = relative(out, p).split("\\").join("/");
			files[`/${rel}`] = { file: rel, type: TYPES[extname(p)] ?? "application/octet-stream", immutable: /\.[A-Z0-9]{8}\.[a-z0-9]+$/.test(rel) };
		}
	}
};
walk(out);
writeFileSync(join(out, "manifest.json"), `${JSON.stringify({ files }, null, 1)}\n`);
const size = (f) => readFileSync(join(out, f)).length;
console.log(`dist/web: ${js} ${(size(js) / 1024).toFixed(1)} KB, ${css} ${(size(css) / 1024).toFixed(1)} KB, ${fonts.length} fonts ${(fonts.reduce((n, f) => n + size(f), 0) / 1024).toFixed(0)} KB`);
