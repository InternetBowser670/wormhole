# Wormhole site

```bash
npm install
npm run dev
```

Deploy from this directory:

```bash
npx vercel
```

`NEXT_PUBLIC_BACKEND_ORIGIN` stays empty unless you set it. An empty origin means the demo does not call a server, and Open fixture does not navigate. `/dashboard` and `/admin` show the embedder and admin dashboards with fixture rows. Account changes stay on the Wormhole server.
