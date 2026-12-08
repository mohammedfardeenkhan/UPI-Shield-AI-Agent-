# UPI Shield AI

Minimal full-stack dashboard for AI-assisted risk assessment of suspicious SMS messages, UPI payment requests, and URLs using **Google Gemini** via a **Python FastAPI** backend and **React + Vite** frontend, with automatic rule-based fallback.

> **Disclaimer:** Results are AI-assisted assessments, not verified fraud findings. Always verify payment requests directly inside your official bank or UPI app.

## 1. Configure Gemini API Key

Edit `backend/.env` and replace the placeholder with your real Gemini API key:

```env
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.1-flash-lite
```

The API key is read only by the FastAPI backend and is never exposed to frontend code. If the key is left as a placeholder or Gemini is unreachable, the backend automatically uses its rule-based fallback detector.

## 2. Run the Backend (FastAPI)

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn main:app --reload --port 8000
```

## 3. Run the Frontend (React + Vite)

```powershell
cd frontend
npm run dev
```

Open `http://localhost:5173` in your browser.

