import assert from "node:assert/strict";
import test from "node:test";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { WormholeFrame } from "./WormholeFrame.js";

const sessionUrl = "../frame/index.html?token=demo";

test("WormholeFrame renders an iframe for the session URL", () => {
  const html = renderToStaticMarkup(
    React.createElement(WormholeFrame, { sessionUrl, title: "Browse" }),
  );
  assert.match(html, /<iframe\b/);
  assert.match(html, /src="\.\.\/frame\/index\.html\?token=demo"/);
  assert.match(html, /title="Browse"/);
  assert.doesNotMatch(html, /scrolling="no"/);
  assert.doesNotMatch(html, /rewriter-wasm|<script|WebSocket/);
});
