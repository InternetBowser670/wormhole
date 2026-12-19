# Wormhole CLI (`@internetbowser/wormhole-cli`)

Official command-line tool for interacting with the [Wormhole](https://wormhole.internetbowser.com) hosted C++20 web proxy API (`POST /v1/users`, `POST /v1/sessions`, `POST /v1/topup`, `GET /status`, and `/t/<token>/...` / `/p/<token>/<target-url>` helpers).

## Usage from a Repository Checkout

`@internetbowser/wormhole-cli` is not currently published on npm (`npm install` / `npx` from the registry is unavailable). Clone the repository and link it locally:

```bash
git clone https://github.com/InternetBowser670/wormhole.git
cd wormhole
npm --prefix cli link
wormhole --help
```

Or run directly without linking:

```bash
node cli/bin/wormhole.mjs status
```

## Environment Variables

| Variable | Description | Default |
| --- | --- | --- |
| `WORMHOLE_API_ORIGIN` | Hosted or self-hosted Wormhole C++ server origin | `https://wormhole-api.internetbowser.com` |
| `WORMHOLE_API_SECRET` | Server-only embedder secret (`whk_...`) from `/dashboard` | _(required for `users` and `sessions`)_ |

## Commands

```bash
# 1. Check live API health and version
wormhole status
wormhole status --json

# 2. Create an end user with a 10 MiB byte budget
export WORMHOLE_API_SECRET="whk_..."
wormhole users create --remaining-bytes 10485760 --json

# 3. Mint a 1-hour browse session for that end user
wormhole sessions create --user usr_... --ttl 3600 --json

# 4. Build a proxied URL for an existing session token
wormhole proxy-url --token <token> https://example.com/

# 5. Provision or inspect load-balanced backend VMs (from repo checkout)
wormhole lb status
```

## Links

- CLI reference page: https://wormhole.internetbowser.com/cli
- HTTP API reference: https://wormhole.internetbowser.com/docs/api
- OpenAPI 3.1 schema: https://wormhole.internetbowser.com/openapi.json
- Agent instructions: https://wormhole.internetbowser.com/llms.txt
- Support: internetbowsergd@gmail.com
