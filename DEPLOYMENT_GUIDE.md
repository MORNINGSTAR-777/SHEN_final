# SHEN — Production Deployment Guide (Vercel + Render + Neon)

This guide covers deploying **SHEN (Secure Hybrid Environment Network)** using the free-tier split architecture:
- **Frontend:** Vercel (`frontend/react-dashboard`, React + TypeScript + Vite)
- **Backend:** Render (`backend/main.py`, FastAPI + WebSockets)
- **Database:** Neon PostgreSQL (`DATABASE_URL` with SSL; local SQLite preserved for dev)

---

## 1. Neon PostgreSQL Setup

1. Create a free account and project at [neon.tech](https://neon.tech).
2. In the Neon Console, open **Connection Details** and copy the **Connection string** (pooled or direct), e.g.:
   ```text
   postgresql://USER:PASSWORD@ep-your-project.region.aws.neon.tech/neondb?sslmode=require
   ```
3. **SSL & Driver Compatibility:**
   - `database/db.py` automatically normalizes `postgres://` and `postgresql://` to `postgresql+psycopg://` (using `psycopg[binary]` v3) and appends `sslmode=require` for non-local PostgreSQL hosts if missing.
   - Do **not** commit this URL to Git; set it only in Render's environment variables.
4. On first backend startup, `init_db()` idempotently creates all required tables (`CREATE TABLE IF NOT EXISTS ...`) and seeds baseline tenants (`T001`, `T002`, `T003`) and the MITRE ATT&CK catalogue only when empty. Existing production tables are never dropped or overwritten on restart.

---

## 2. Render Backend Setup

You can deploy via **Blueprint** (using `render.yaml`) or manually as a **Web Service**:

| Setting | Value |
|---|---|
| **Root Directory** | `.` (repository root) |
| **Runtime** | `Python 3` (`PYTHON_VERSION=3.12.8`, also in `.python-version`) |
| **Build Command** | `pip install -r requirements.txt` |
| **Start Command** | `uvicorn backend.main:app --host 0.0.0.0 --port $PORT` |
| **Health Check Path** | `/health` |
| **Plan** | `Free` |

### Render Environment Variables
| Key | Value |
|---|---|
| `DATABASE_URL` | Your Neon PostgreSQL connection string (`postgresql://...?sslmode=require`) |
| `ALLOWED_ORIGINS` | Your Vercel frontend URL, e.g. `https://shen-dashboard.vercel.app` (no trailing slash; comma-separated for multiple origins) |
| `PYTHON_VERSION` | `3.12.8` |
| `DB_POOL_SIZE` | `5` *(optional)* |
| `DB_MAX_OVERFLOW` | `10` *(optional)* |
| `SHEN_ADMIN_EMAIL` | `security-admin@shen.cloud` *(optional)* |

---

## 3. Vercel Frontend Setup

1. Import the GitHub repository in [vercel.com](https://vercel.com).
2. Configure the project:

| Setting | Value |
|---|---|
| **Framework Preset** | `Vite` |
| **Root Directory** | `frontend/react-dashboard` *(recommended; `frontend/react-dashboard/vercel.json` handles SPA routing)* |
| **Build Command** | `npm run build` |
| **Output Directory** | `dist` |

*(If you leave Root Directory as `.`, the root `vercel.json` builds `frontend/react-dashboard` and outputs `frontend/react-dashboard/dist` with SPA fallback.)*

### Vercel Environment Variables
| Key | Value |
|---|---|
| `VITE_API_BASE_URL` | `https://YOUR-BACKEND.onrender.com` *(no trailing slash)* |
| `VITE_WS_BASE_URL` | `wss://YOUR-BACKEND.onrender.com/ws/simulation` |

> **Important:** After adding or changing `VITE_*` variables in Vercel, trigger a **Redeploy** so Vite bakes them into the static bundle.

---

## 4. Step-by-Step Deployment Order

1. **Provision Neon**: Create the database and copy `DATABASE_URL`.
2. **Deploy Backend on Render**: Connect your GitHub repo, set `DATABASE_URL`, and deploy. Confirm `https://YOUR-BACKEND.onrender.com/health` returns `{"status":"healthy",...}`.
3. **Deploy Frontend on Vercel**: Connect your GitHub repo with Root Directory `frontend/react-dashboard`, set `VITE_API_BASE_URL` and `VITE_WS_BASE_URL`, and deploy.
4. **Update Render CORS**: Set `ALLOWED_ORIGINS=https://YOUR-FRONTEND.vercel.app` in Render (and redeploy/restart) so the Vercel origin is allowed for REST and WebSockets.

---

## 5. Git Commands to Commit & Push

```bash
git add .env.example .gitignore DEPLOYMENT_GUIDE.md backend/main.py database/db.py frontend/react-dashboard/src/App.tsx frontend/react-dashboard/vercel.json render.yaml requirements.txt vercel.json
git commit -m "Configure SHEN for Vercel, Render, and Neon PostgreSQL deployment"
git push origin main
```

---

## 6. Known Free-Tier Limitations

- **Render Free Web Service Cold Starts:** Free instances spin down after ~15 minutes of inactivity; the first request or WebSocket connection after idle may take 30–60 seconds to wake up.
- **Single-Instance In-Memory Simulation State:** `SimulationOrchestrator` (`simulation/orchestrator.py`) and `WebSocketManager` run in-process. Keep Render scaled to 1 instance; restarting the instance resets active simulation loops (persisted events, alerts, incidents, and attack graph nodes remain in Neon PostgreSQL).
- **Simulated Multi-Cloud & Kubernetes Enforcement:** AWS (`T001`), Azure (`T002`), and GCP (`T003`) telemetry and Calico `NetworkPolicy` enforcement (`simulate_kubectl=True`) are simulated in-process; live Minikube/Falco/Flower gRPC clusters require local/Kubernetes infrastructure.

---

## 7. Final Verification Checklist

- [ ] `https://YOUR-BACKEND.onrender.com/health` returns `200 OK` with `"status": "healthy"`.
- [ ] `https://YOUR-BACKEND.onrender.com/api/stats` returns `200 OK` with Neon-backed counts.
- [ ] Vercel dashboard loads at `https://YOUR-FRONTEND.vercel.app` and `/login` resolves without 404.
- [ ] Browser DevTools **Network** tab shows REST calls to `https://YOUR-BACKEND.onrender.com/api/...` succeeding (no CORS errors).
- [ ] Browser DevTools **Network → WS** tab shows an active `wss://YOUR-BACKEND.onrender.com/ws/simulation` connection receiving `initial_state`.
- [ ] Starting, pausing, stopping, and resetting a simulation updates KPIs, Live Log, Threat Intelligence, and Cross-Cloud Attack Graph cleanly.
