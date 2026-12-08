from pathlib import Path
import os

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from analyzer import analyze_content, is_api_key_configured
from schemas import AnalyzeRequest, AnalyzeResponse

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env")

app = FastAPI(
    title="UPI Shield AI API",
    description="AI-assisted UPI scam message, payment request, and URL analyzer powered by Google Gemini with rule-based fallback.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.get("/api/health")
async def health_check() -> dict[str, object]:
    """Report backend readiness and whether a non-placeholder Gemini key is configured."""
    gemini_ready = is_api_key_configured(os.getenv("GEMINI_API_KEY"))
    return {
        "status": "ok",
        "gemini_configured": gemini_ready,
        "model": os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite"),
        "fallback_mode": "rule_based_fallback",
    }


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze_scam_content(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze suspicious SMS, UPI payment request, or URL using Gemini or rule-based fallback."""
    return await analyze_content(content=payload.content, input_type=payload.input_type)

