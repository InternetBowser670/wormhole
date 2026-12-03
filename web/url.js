const FIXTURE_TARGET = "https://fixture.local/page";

export function fixtureCheck(target) {
  return target === FIXTURE_TARGET;
}

export function buildProxyUrl(frameOrigin, token, target) {
  if (!fixtureCheck(target)) {
    return { ok: false };
  }
  return {
    ok: true,
    url: frameOrigin + "/p/" + token + "/" + FIXTURE_TARGET,
  };
}

export function proxyCall(backendOrigin, token) {
  const origin = (backendOrigin || "").replace(/\/$/, "");
  if (!origin) {
    return { ok: false, reason: "missing-origin" };
  }
  return buildProxyUrl(origin, token, FIXTURE_TARGET);
}
