# PPG EVE Tools — Session 5
**PlayPointGames | by crazey_beryn**

## What's New in Session 5
- **Session History** — Every ISK session is automatically saved to `history.json`. View total sessions, all-time ISK earned, and avg ISK/hr. Filter by character. Delete individual entries or clear all.
- **PPG Promo Banners** — Two dismissible banners shown on the fleet overview: Markee Dragon affiliate link and PPG Rewards link. Dismissed per browser session.
- **Auto-Updater** — On launch, the app checks your GitHub repo for a new release. If a newer version exists, a gold badge appears in the header. Click it to open the download modal.
- **PPG Logo** — Your PPG logo now appears in the header (falls back to hex badge if image isn't found).

## Setup

### 1. Install dependencies
```
npm install
```

### 2. Configure `.env`
```
EVE_CLIENT_ID=your_client_id
EVE_SECRET_KEY=your_secret_key
EVE_CALLBACK_URL=http://localhost:3000/callback
SESSION_SECRET=change-me-to-random-string
PORT=3000

# Session 5: Optional — set this to enable update checks
# Format: owner/repository-name on GitHub
GITHUB_REPO=PlayPointGames/ppg-eve-tools
```

### 3. Run the app
```
npm start       (Electron desktop app)
node server.js  (Web browser mode)
```

## Session History
- History is saved automatically when you click **■ STOP** on any character session
- Minimum 10 seconds for a session to be recorded
- Stored in `history.json` — up to 200 entries kept
- View it by clicking the 📋 button in the sidebar

## Auto-Updater
- Set `GITHUB_REPO` in `.env` to your repo (e.g. `PlayPointGames/ppg-eve-tools`)
- The app checks 3 seconds after launch
- Compares `package.json` version vs latest GitHub release tag
- Gold badge appears in top-right if an update is available

## Promo Banners
- Markee Dragon: https://store.markeedragon.com/affiliate.php?id=1198
- PPG Rewards:   https://playpointgames.com/r/0e02f0d5
- Dismiss with the ✕ in each banner corner (stays dismissed for the session)

## Files
| File | Purpose |
|------|---------|
| `server.js` | Main server — all API routes, session history, update check |
| `public/index.html` | Main UI — fleet view, history view, banners |
| `public/overlay.html` | OBS browser source overlay |
| `fleets.json` | Auto-created — fleet & member persistence |
| `history.json` | Auto-created — session history log |
| `.env` | Your config — never share this |
| `assets/ppg-logo.jpg` | PPG logo shown in header |

## Session History API
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/history` | Get history (query: ?charId=, ?limit=) |
| DELETE | `/api/history/:id` | Delete one entry |
| DELETE | `/api/history` | Clear all (or ?charId= for one character) |

## Update Check API
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/update/check` | Returns { updateAvailable, current, latest, downloadUrl } |
