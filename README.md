# PhishGuard

Real-time phishing and scam link checker. Static frontend (GitHub Pages) + Flask API.

## Run locally
```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py                                        # http://localhost:5000
```
Open `frontend/index.html` in a browser and start typing a link.

## Deploy with GitHub
1. Create a GitHub repo and push this folder to `main`.
2. **Backend** (GitHub Pages can't run Python): deploy `backend/` to Render, Railway or Fly.io.
   - Start command: `gunicorn app:app`
   - Env vars: `ALLOWED_ORIGIN=https://<you>.github.io`, optional `SAFE_BROWSING_API_KEY`
3. In `frontend/index.html`, change `const API` to your backend URL and push.
4. Repo **Settings > Pages > Source: GitHub Actions**. The workflow in `.github/workflows/pages.yml` publishes `frontend/`.

## Notes
- Detection is heuristic (structure, keywords, look-alike brands) plus optional Google Safe Browsing.
  It will miss some scams and flag some safe sites, so treat it as a warning aid.
- Never store users' checked URLs without telling them; URLs can contain private tokens.
