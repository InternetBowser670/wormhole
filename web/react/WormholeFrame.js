import React from "react";

export function WormholeFrame({ sessionUrl, title }) {
  return React.createElement("iframe", { src: sessionUrl, title, width: "100%", height: 600 });
}
