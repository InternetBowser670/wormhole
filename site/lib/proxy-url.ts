// Same rule as web/url.js: only the fixture target is allowed, and an empty origin does not navigate.
export const FIXTURE_TARGET = "https://fixture.local/page";

export function fixtureCheck(target: string) {
  return target === FIXTURE_TARGET;
}

export function buildProxyUrl(frameOrigin: string, token: string, target: string) {
  if (!fixtureCheck(target)) {
    return { ok: false as const, reason: "not-fixture" as const };
  }
  return {
    ok: true as const,
    url: `${frameOrigin}/p/${token}/${FIXTURE_TARGET}`,
  };
}

export function proxyCall(backendOrigin: string, token: string, target: string = FIXTURE_TARGET) {
  const origin = (backendOrigin || "").replace(/\/$/, "");
  if (!origin) {
    return { ok: false as const, reason: "missing-origin" as const };
  }
  return buildProxyUrl(origin, token, target);
}
