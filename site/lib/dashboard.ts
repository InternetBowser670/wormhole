export const DEFAULT_BACKEND_ORIGIN = "https://wormhole-api.internetbowser.com";

export function backendOrigin() {
  return (process.env.NEXT_PUBLIC_BACKEND_ORIGIN || DEFAULT_BACKEND_ORIGIN)
    .trim()
    .replace(/\/$/, "");
}

export function canAccessAdminDashboard() {
  return process.env.WORMHOLE_ADMIN_PREVIEW === "1";
}

export type FixtureEmbedder = {
  name: string;
  email: string;
  subject: string;
  admin: boolean;
  unlimited: boolean;
  balance: number;
};

export type FixtureUser = {
  id: string;
  embedderId: string;
  consumed: number;
  remaining: number;
};

export const fixtureOperator: FixtureEmbedder = {
  name: "Fixture operator",
  email: "operator@fixture.local",
  subject: "fixture-operator",
  admin: true,
  unlimited: false,
  balance: 1048576,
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
