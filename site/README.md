# Wormhole site

```bash
npm install
npm run dev
```

Deploy from this directory:

```bash
npx vercel
```

`NEXT_PUBLIC_BACKEND_ORIGIN` defaults to `https://wormhole-api.internetbowser.com` and can be overridden to point at another Wormhole API server. `/dashboard` and `/admin` connect to that server (`WORMHOLE_ADMIN_PREVIEW=1` enables the admin preview when no live admin session is active).
