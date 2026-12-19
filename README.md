# KunalShield — Advanced AI-Powered Windows Antivirus & Security Platform

**Tagline:** Your Laptop. Your Security. Your Control.

KunalShield is a personal Windows security platform combining a React/TypeScript UI, an Express/TypeScript API, a local **SQLite** database (`node:sqlite`), real-time folder protection, SHA-256 hash intelligence, YARA signature scanning, Windows PE static analysis, local ONNX/EMBER-inspired ML scoring, ransomware early-warning heuristics, encrypted quarantine management, and Microsoft Defender visibility.

---

## Architecture

1. **Frontend (`frontend/`)**: React 18, TypeScript, Vite, Tailwind CSS, Zustand, TanStack Query, Axios, Socket.IO Client, Recharts, React Hook Form, Zod.
2. **Backend (`backend/`)**: Node.js, Express, TypeScript, **Local SQLite (`node:sqlite`)**, JWT, bcrypt, Socket.IO, Helmet, Rate Limiting, Zod.
3. **Security Engine & Local Windows Security Agent (`backend/src/services/agent/`)**: Lightweight Node.js process communicating outbound over authenticated Socket.IO (`AGENT_SECRET`) for authorized local file scanning, Chokidar folder monitoring, Windows process/startup inspection, DPAPI-protected quarantine, and Microsoft Defender integration.

> **Important Security & Technical Notes:**
> - User-space monitoring (Chokidar) observes filesystem events in selected folders and does **not** claim kernel-level pre-execution interception.
> - KunalShield works **alongside** Microsoft Defender and never disables Defender or silently alters Windows security policies.
> - No personal file contents or binaries are ever stored in the database or uploaded to third-party AI services.

---

## 1. Prerequisites

- **OS:** Windows 10 or Windows 11 (64-bit)
- **Node.js:** v22.x LTS (includes built-in `node:sqlite` — zero external database server required)
- **PowerShell:** Windows PowerShell 5.1+ (built into Windows)

## 2. Node.js Installation

Verify Node.js and npm in Windows PowerShell:

```powershell
node -v
npm -v
```

If not installed, download the Windows LTS installer from https://nodejs.org/.

## 3. Project Setup

```powershell
cd "c:\Users\kunal\IdeaProjects\aivirus scan"
```

## 4. Backend Installation

```powershell
cd backend
npm install
```

## 5. Frontend Installation

```powershell
cd ..\frontend
npm install
```

## 6. Database Configuration (Local SQLite)

Create `backend\.env` from `backend\.env.example`:

```powershell
cd ..\backend
Copy-Item .env.example .env
```

Edit `backend\.env` and set your `JWT_SECRET` and `AGENT_SECRET` (SQLite defaults to `data/kunalshield.db` automatically):

```env
PORT=5000
NODE_ENV=development
SQLITE_DB_PATH=data/kunalshield.db
JWT_SECRET=your_long_random_secret_at_least_32_characters
JWT_EXPIRES_IN=7d
CLIENT_URL=http://localhost:5173
AGENT_SECRET=your_secure_agent_secret
AGENT_ID=local-windows-agent-1
BACKEND_URL=http://localhost:5000
```

Create `frontend\.env` from `frontend\.env.example`:

```powershell
cd ..\frontend
Copy-Item .env.example .env
```

## 7. Database Initialization

When the backend starts, it automatically creates `backend/data/kunalshield.db` (SQLite with WAL mode), initializes all tables and indexes (`users`, `scans`, `scanResults`, `threats`, `quarantine`, `monitoringEvents`, `settings`, `signatureVersions`, `modelVersions`, and `notifications`), and seeds signature/model version metadata.

## 8. Starting the Backend

```powershell
cd backend
npm run dev
```

The API server listens on `http://localhost:5000` (health check: `GET /api/health`).

## 9. Starting the Frontend

In a second PowerShell terminal:

```powershell
cd frontend
npm run dev
```

Open `http://localhost:5173` in your browser and register your administrator account.

## 10. Installing & Starting the Local Windows Security Agent

In a third PowerShell terminal:

```powershell
cd backend
npm run agent:dev
```

For production (after `npm run build`):

```powershell
cd backend
npm run agent:start
```

To optionally register the compiled agent in Windows user startup (`HKCU\...\Run`) with your explicit consent:

```powershell
node dist/services/agent/agentRunner.js --install-startup
# To remove:
node dist/services/agent/agentRunner.js --remove-startup
```

## 11. Running Tests

Backend & Security Engine tests (Vitest + Supertest):

```powershell
cd backend
npm test
```

Frontend component & form tests (Vitest + React Testing Library):

```powershell
cd frontend
npm test
```

## 12. Production Build

```powershell
cd backend
npm run build

cd ..\frontend
npm run build
```

## 13. Running as a Windows Desktop App (.exe)

1. Build backend and frontend first (`npm run build:all` from the root folder).
2. Install Electron dependencies in the root folder:
   ```powershell
   npm install
   ```
3. Launch the desktop app window directly:
   ```powershell
   npm run desktop:dev
   ```
4. Or build a standalone Windows `.exe` installer & portable executable into `dist-desktop/`:
   ```powershell
   npm run desktop:build
   ```

## 14. Installing as a Mobile App (Android & iOS PWA)

KunalShield includes a Web App Manifest (`manifest.webmanifest`) and Service Worker (`sw.js`) for mobile installation:

1. Start the backend with `SERVE_FRONTEND=true` (or run `npm run desktop:dev`) and ensure Windows Firewall allows port `5000` on your Private Wi-Fi network.
2. On your phone (connected to the same Wi-Fi), open `http://<YOUR_PC_LAN_IP>:5000`.
3. **Android (Chrome)**: Tap **Menu (⋮) → Install app** (or **Add to Home screen**).
4. **iPhone (Safari)**: Tap **Share → Add to Home Screen**.
