export const DEFAULT_BACKEND_ORIGIN = "https://wormhole-api.internetbowser.com";

export function backendOrigin() {
  return (process.env.NEXT_PUBLIC_BACKEND_ORIGIN || DEFAULT_BACKEND_ORIGIN)
    .trim()
    .replace(/\/$/, "");
}

export function canAccessAdminDashboard() {
  return process.env.WORMHOLE_ADMIN_PREVIEW === "1";
}

export type CustomDomainConfig = {
  mode: "" | "path_rewrite" | "subdomain";
  scheme: string;
  host: string;
  prefix: string;
  publicBase: string;
  verified: boolean;
  encodeTargets: boolean;
  isDefault?: boolean;
  createdAt?: number;
  verifyToken?: string;
  txtRecordName: string;
  txtRecordValue?: string;
  challengeUrl: string;
};

export type TrialState = {
  status:
    | "eligible"
    | "active"
    | "expired"
    | "exhausted"
    | "not_applicable"
    | "disabled";
  eligible: boolean;
  active: boolean;
  ended: boolean;
  startedAtEpochSec: number;
  expiresAtEpochSec: number;
  remainingSeconds: number;
  remainingBytes: number;
  totalBytes: number;
  durationSeconds: number;
  mediaBlocked: boolean;
};

export type EmbedderAccount = {
  name: string;
  email: string;
  subject: string;
  admin: boolean;
  unlimited: boolean;
  balance: number;
  hasSecret?: boolean;
  secretPrefix?: string;
  customDomain?: CustomDomainConfig;
  customDomains?: CustomDomainConfig[];
  trial?: TrialState;
};

export type UserAccount = {
  id: string;
  embedderId: string;
  consumed: number;
  remaining: number;
};

export type BillingInfo = {
  enabled: boolean;
  network: string;
  asset: string;
  assetName: string;
  assetVersion: string;
  payTo: string;
  amount: string;
  bytesPerUnit: number;
  creditBytes: number;
  overageAmount: string;
  overageBytesPerUnit: number;
  overageCreditBytes: number;
  trialDurationSeconds: number;
  trialBytes: number;
  trialMediaBlocked: boolean;
  devSignerEnabled: boolean;
  facilitatorMode: "in-process" | "remote";
};

export type SignedInDashboardSession = {
  signedIn: true;
  googleConfigured: boolean;
  billing?: BillingInfo;
  csrf: string;
  embedder: EmbedderAccount;
  ownUsers?: UserAccount[];
  admins?: string[];
  embedders?: EmbedderAccount[];
  users?: UserAccount[];
};

export type SignedOutDashboardSession = {
  signedIn: false;
  googleConfigured: boolean;
  billing?: BillingInfo;
};

export type DashboardSessionPayload =
  | SignedInDashboardSession
  | SignedOutDashboardSession;

export type DashboardActionResult =
  | { ok: true; session: DashboardSessionPayload }
  | { ok: false; error: string };

export type RotateSecretResult =
  | {
      ok: true;
      secret: string;
      secretPrefix: string;
      session: SignedInDashboardSession;
    }
  | { ok: false; error: string };

export type FixtureEmbedder = EmbedderAccount;
export type FixtureUser = UserAccount;

export const fixtureOperator: FixtureEmbedder = {
  name: "Fixture operator",
  email: "operator@fixture.local",
  subject: "fixture-operator",
  admin: true,
  unlimited: false,
  balance: 1048576,
  hasSecret: true,
  secretPrefix: "whk_f1a2b3c4",
};

export const fixtureEmbedders: readonly FixtureEmbedder[] = [
  fixtureOperator,
  {
    name: "Fixture member",
    email: "member@fixture.local",
    subject: "fixture-member",
    admin: false,
    unlimited: true,
    balance: 0,
    hasSecret: false,
    secretPrefix: "",
  },
];

export const fixtureAdmins = ["operator@fixture.local", "fixture-operator"] as const;

export const fixtureUsers: readonly FixtureUser[] = [
  {
    id: "visitor-1",
    embedderId: "fixture-operator",
    consumed: 128,
    remaining: 1048576,
  },
  {
    id: "visitor-2",
    embedderId: "fixture-member",
    consumed: 0,
    remaining: 0,
  },
];

export function authErrorMessage(code: string | null): string | null {
  if (!code) return null;
  switch (code) {
    case "state_mismatch":
      return "Your sign-in state expired or did not match. Please try signing in with Google again.";
    case "bad_signature":
      return "Google’s identity signature could not be verified. Please try again.";
    case "bad_issuer":
      return "The identity token issuer did not match Google.";
    case "bad_audience":
      return "The identity token audience did not match this Wormhole server.";
    case "expired":
      return "The Google sign-in token expired before it could be verified. Please try again.";
    case "malformed":
      return "Google sign-in did not complete cleanly. Please try again.";
    default:
      return `Google sign-in failed (${code}). Please try again.`;
  }
}

export function authStartUrl(
  origin: string,
  nextPath: "/dashboard" | "/admin" | "/demo" = "/dashboard",
): string {
  const clean = origin.replace(/\/$/, "");
  if (nextPath === "/admin") {
    return `${clean}/auth/google?next=%2Fadmin`;
  }
  if (nextPath === "/demo") {
    return `${clean}/auth/google?next=%2Fdemo`;
  }
  return `${clean}/auth/google`;
}

function parseCustomDomain(raw: unknown): CustomDomainConfig | undefined {
  if (typeof raw !== "object" || raw === null) return undefined;
  const cd = raw as Record<string, unknown>;
  const mode =
    cd.mode === "path_rewrite" || cd.mode === "subdomain" ? cd.mode : "";
  return {
    mode,
    scheme: typeof cd.scheme === "string" && cd.scheme ? cd.scheme : "https",
    host: typeof cd.host === "string" ? cd.host : "",
    prefix: typeof cd.prefix === "string" ? cd.prefix : "",
    publicBase: typeof cd.publicBase === "string" ? cd.publicBase : "",
    verified: cd.verified === true,
    encodeTargets: cd.encodeTargets === true,
    isDefault: cd.isDefault === true,
    createdAt: typeof cd.createdAt === "number" ? cd.createdAt : 0,
    verifyToken: typeof cd.verifyToken === "string" ? cd.verifyToken : undefined,
    txtRecordName: typeof cd.txtRecordName === "string" ? cd.txtRecordName : "",
    txtRecordValue:
      typeof cd.txtRecordValue === "string" ? cd.txtRecordValue : undefined,
    challengeUrl: typeof cd.challengeUrl === "string" ? cd.challengeUrl : "",
  };
}

function parseTrialState(raw: unknown): TrialState | undefined {
  if (typeof raw !== "object" || raw === null) return undefined;
  const t = raw as Record<string, unknown>;
  const status =
    t.status === "eligible" ||
    t.status === "active" ||
    t.status === "expired" ||
    t.status === "exhausted" ||
    t.status === "not_applicable" ||
    t.status === "disabled"
      ? t.status
      : "disabled";
  return {
    status,
    eligible: t.eligible === true,
    active: t.active === true,
    ended: t.ended === true,
    startedAtEpochSec:
      typeof t.startedAtEpochSec === "number" ? t.startedAtEpochSec : 0,
    expiresAtEpochSec:
      typeof t.expiresAtEpochSec === "number" ? t.expiresAtEpochSec : 0,
    remainingSeconds:
      typeof t.remainingSeconds === "number" ? t.remainingSeconds : 0,
    remainingBytes:
      typeof t.remainingBytes === "number" ? t.remainingBytes : 0,
    totalBytes: typeof t.totalBytes === "number" ? t.totalBytes : 40000000,
    durationSeconds:
      typeof t.durationSeconds === "number" ? t.durationSeconds : 600,
    mediaBlocked: t.mediaBlocked !== false,
  };
}

function parseEmbedderAccount(raw: unknown): EmbedderAccount | null {
  if (typeof raw !== "object" || raw === null) return null;
  const emb = raw as Record<string, unknown>;
  if (
    typeof emb.subject !== "string" ||
    typeof emb.email !== "string" ||
    typeof emb.name !== "string" ||
    typeof emb.admin !== "boolean" ||
    typeof emb.unlimited !== "boolean" ||
    typeof emb.balance !== "number"
  ) {
    return null;
  }
  return {
    subject: emb.subject,
    email: emb.email,
    name: emb.name,
    admin: emb.admin,
    unlimited: emb.unlimited,
    balance: emb.balance,
    hasSecret: typeof emb.hasSecret === "boolean" ? emb.hasSecret : false,
    secretPrefix: typeof emb.secretPrefix === "string" ? emb.secretPrefix : "",
    customDomain: parseCustomDomain(emb.customDomain),
    customDomains: Array.isArray(emb.customDomains)
      ? emb.customDomains
          .map(parseCustomDomain)
          .filter((item): item is CustomDomainConfig => item !== undefined && item.host !== "")
      : undefined,
    trial: parseTrialState(emb.trial),
  };
}

function parseUserAccount(raw: unknown): UserAccount | null {
  if (typeof raw !== "object" || raw === null) return null;
  const u = raw as Record<string, unknown>;
  if (
    typeof u.id !== "string" ||
    typeof u.embedderId !== "string" ||
    typeof u.consumed !== "number" ||
    typeof u.remaining !== "number"
  ) {
    return null;
  }
  return {
    id: u.id,
    embedderId: u.embedderId,
    consumed: u.consumed,
    remaining: u.remaining,
  };
}

function parseBillingInfo(raw: unknown): BillingInfo | undefined {
  if (typeof raw !== "object" || raw === null) return undefined;
  const b = raw as Record<string, unknown>;
  if (typeof b.network !== "string" || typeof b.asset !== "string" || typeof b.payTo !== "string") {
    return undefined;
  }
  return {
    enabled: b.enabled !== false,
    network: b.network,
    asset: b.asset,
    assetName: typeof b.assetName === "string" ? b.assetName : "USDC",
    assetVersion: typeof b.assetVersion === "string" ? b.assetVersion : "2",
    payTo: b.payTo,
    amount: typeof b.amount === "string" ? b.amount : "12000000",
    bytesPerUnit: typeof b.bytesPerUnit === "number" ? b.bytesPerUnit : 16667,
    creditBytes: typeof b.creditBytes === "number" ? b.creditBytes : 200004000000,
    overageAmount: typeof b.overageAmount === "string" ? b.overageAmount : "30000",
    overageBytesPerUnit: typeof b.overageBytesPerUnit === "number" ? b.overageBytesPerUnit : 33334,
    overageCreditBytes: typeof b.overageCreditBytes === "number" ? b.overageCreditBytes : 1000020000,
    trialDurationSeconds: typeof b.trialDurationSeconds === "number" ? b.trialDurationSeconds : 600,
    trialBytes: typeof b.trialBytes === "number" ? b.trialBytes : 40000000,
    trialMediaBlocked: b.trialMediaBlocked !== false,
    devSignerEnabled: b.devSignerEnabled === true,
    facilitatorMode: b.facilitatorMode === "remote" ? "remote" : "in-process",
  };
}

function parseSessionPayload(raw: unknown): DashboardSessionPayload | null {
  if (typeof raw !== "object" || raw === null) return null;
  const record = raw as Record<string, unknown>;
  const billing = parseBillingInfo(record.billing);
  if (record.signedIn === false) {
    return {
      signedIn: false,
      googleConfigured: record.googleConfigured !== false,
      billing,
    };
  }
  if (record.signedIn === true && typeof record.csrf === "string") {
    const embedder = parseEmbedderAccount(record.embedder);
    if (embedder) {
      const payload: SignedInDashboardSession = {
        signedIn: true,
        googleConfigured: record.googleConfigured !== false,
        billing,
        csrf: record.csrf,
        embedder,
      };
      if (Array.isArray(record.ownUsers)) {
        payload.ownUsers = record.ownUsers
          .map(parseUserAccount)
          .filter((item): item is UserAccount => item !== null);
      }
      if (Array.isArray(record.admins)) {
        payload.admins = record.admins.filter(
          (item): item is string => typeof item === "string",
        );
      }
      if (Array.isArray(record.embedders)) {
        payload.embedders = record.embedders
          .map(parseEmbedderAccount)
          .filter((item): item is EmbedderAccount => item !== null);
      }
      if (Array.isArray(record.users)) {
        payload.users = record.users
          .map(parseUserAccount)
          .filter((item): item is UserAccount => item !== null);
      }
      return payload;
    }
  }
  return null;
}

export async function fetchDashboardSession(
  origin: string,
  signal?: AbortSignal,
): Promise<DashboardSessionPayload> {
  const clean = origin.replace(/\/$/, "");
  const response = await fetch(`${clean}/dashboard/session`, {
    method: "GET",
    credentials: "include",
    cache: "no-store",
    headers: { Accept: "application/json" },
    signal,
  });
  if (!response.ok) {
    throw new Error(`Dashboard session check failed with HTTP ${response.status}.`);
  }
  const parsed = parseSessionPayload(await response.json());
  if (!parsed) {
    throw new Error("Dashboard session response was unreadable.");
  }
  return parsed;
}

export async function postDashboardAction(
  origin: string,
  path:
    | "/dashboard/grant"
    | "/dashboard/admin"
    | "/dashboard/users"
    | "/dashboard/balance"
    | "/dashboard/trial"
    | "/dashboard/domain"
    | "/dashboard/domains"
    | "/dashboard/domain/verify"
    | "/dashboard/domain/default"
    | "/dashboard/logout",
  fields: Record<string, string>,
): Promise<DashboardActionResult> {
  const clean = origin.replace(/\/$/, "");
  const body = new URLSearchParams(fields);
  try {
    const response = await fetch(`${clean}${path}`, {
      method: "POST",
      credentials: "include",
      cache: "no-store",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: body.toString(),
    });
    let json: unknown = null;
    try {
      json = await response.json();
    } catch {
      json = null;
    }
    if (!response.ok) {
      const errorText =
        typeof json === "object" &&
        json !== null &&
        typeof (json as Record<string, unknown>).error === "string"
          ? ((json as Record<string, unknown>).error as string)
          : `Request failed with HTTP ${response.status}.`;
      return { ok: false, error: errorText };
    }
    const parsed = parseSessionPayload(json);
    if (!parsed) {
      return { ok: false, error: "Server returned an unreadable dashboard response." };
    }
    return { ok: true, session: parsed };
  } catch {
    return { ok: false, error: "Could not reach the Wormhole API server." };
  }
}

export async function rotateEmbedderSecret(
  origin: string,
  csrf: string,
): Promise<RotateSecretResult> {
  const clean = origin.replace(/\/$/, "");
  const body = new URLSearchParams({ csrf });
  try {
    const response = await fetch(`${clean}/dashboard/secret`, {
      method: "POST",
      credentials: "include",
      cache: "no-store",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: body.toString(),
    });
    let json: unknown = null;
    try {
      json = await response.json();
    } catch {
      json = null;
    }
    if (!response.ok) {
      const errorText =
        typeof json === "object" &&
        json !== null &&
        typeof (json as Record<string, unknown>).error === "string"
          ? ((json as Record<string, unknown>).error as string)
          : `Request failed with HTTP ${response.status}.`;
      return { ok: false, error: errorText };
    }
    if (typeof json !== "object" || json === null) {
      return { ok: false, error: "Server returned an unreadable secret response." };
    }
    const record = json as Record<string, unknown>;
    const secret = typeof record.secret === "string" ? record.secret : "";
    const secretPrefix =
      typeof record.secretPrefix === "string" ? record.secretPrefix : "";
    const parsedSession = parseSessionPayload(record.session);
    if (!secret || !parsedSession || !parsedSession.signedIn) {
      return { ok: false, error: "Server returned an incomplete secret response." };
    }
    return {
      ok: true,
      secret,
      secretPrefix: secretPrefix || parsedSession.embedder.secretPrefix || "",
      session: parsedSession,
    };
  } catch {
    return { ok: false, error: "Could not reach the Wormhole API server." };
  }
}
