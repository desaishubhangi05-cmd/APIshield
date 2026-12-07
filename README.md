# APIShield: AI-Powered API Security Intelligence (front-end prototype)

Open `index.html` in a browser. No build step. Deploy by dragging the folder into Netlify Drop or pushing to GitHub Pages.

**Demo mode.** ZAP and Gemini are not connected. The scan, findings, AI explanation and chat answers are simulated for a practice target. Working on what you paste: Sensitive Data detector, JWT Inspector, Decision Simulator. Guided Demo flow: target allowlist -> scan -> evidence -> AI explanation -> suggested fix diff (needs approval) -> safe PoC -> fix verification.

Not built (needs a backend): real OWASP ZAP scanning, live Gemini calls, FastAPI + MongoDB, JWT login, PDF generation on the server (use Print > Save as PDF here).

Only scan systems you own or are authorised to test.
