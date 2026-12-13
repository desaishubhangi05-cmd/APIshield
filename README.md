# APIShield – API Permission Gap Mapper
Frontend: `index.html` (GitHub Pages). Backend: `server.js` (Render, Node 20+, no packages).

## Deploy
1. Push `index.html`, `server.js`, `package.json`, `test.js`, `README.md` to a GitHub repo.
2. Pages: Settings → Pages → deploy from branch `main`, root.
3. Render: New Web Service from the repo. Build: none. Start: `npm start`.
   Env vars: `APP_KEY` (12+ chars), `ALLOWED_ORIGIN` (your Pages URL, no path), `ALLOWED_HOSTS` (hosts you may test), `GEMINI_API_KEY` (optional).
4. Open the Pages site → Analysis → API Permission Gap Mapper.
   Live demo: backend address = your Render URL, target base = same URL, tokens `viewer-demo`, `user-demo`, `analyst-demo`, `admin-demo`.

## Test locally
`npm test`, or `ALLOW_HTTP=1 ALLOWED_HOSTS=localhost APP_KEY=test-key-123456 node server.js`.

## Demo script
Run analysis → see gaps → Unused permissions → create task → Simulated developer fix ON → Retest → Drift shows gaps cleared.
