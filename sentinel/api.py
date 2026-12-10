from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from sentinel.api_models import (
    ScanRequest,
    ScanResponse,
)

from sentinel.engine import HybridAnalysisEngine
from sentinel.rules import RULES


app = FastAPI(
    title="SentinelAI",
    description=(
        "Hybrid AI-powered static security "
        "analysis for Python applications."
    ),
    version="1.0.0",
)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request, exc):

    return JSONResponse(
        status_code=422,
        content={
            "detail": "Invalid request payload"
        },
    )


@app.get("/")
def root():

    return {
        "name": "SentinelAI",
        "version": "1.0.0",
        "description": (
            "AI-powered Python security scanner"
        ),
    }


@app.get("/health")
def health():

    return {
        "status": "healthy"
    }


@app.get("/rules")
def list_rules():

    return [
        {
            "rule_id": rule.rule_id,
            "title": rule.title,
            "severity": rule.severity,
            "confidence": rule.confidence,
        }
        for rule in RULES.values()
    ]


@app.post(
    "/scan",
    response_model=ScanResponse,
)
def scan(request: ScanRequest):

    engine = HybridAnalysisEngine()

    try:

        with TemporaryDirectory() as directory:

            file_path = (
                Path(directory) / "submitted.py"
            )

            file_path.write_text(
                request.code,
                encoding="utf-8",
            )

            findings = engine.scan(
                str(file_path),
                use_ai=request.use_ai,
            )

            for finding in findings:

                finding["file"] = "submitted.py"

    except SyntaxError:

        raise HTTPException(
            status_code=400,
            detail="Invalid Python syntax",
        ) from None

    except (ValueError, RecursionError):

        raise HTTPException(
            status_code=400,
            detail="Unable to analyze submitted code",
        ) from None

    except OSError:

        raise HTTPException(
            status_code=500,
            detail="Unable to process submitted code",
        ) from None

    return ScanResponse(
        total_findings=len(findings),
        ai_enabled=request.use_ai,
        findings=findings,
    )