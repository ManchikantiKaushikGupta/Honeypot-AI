from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
import logging

from backend.api.routes import router as api_router
from backend.config import settings
from backend.database.connection import init_db

logger = logging.getLogger("honeypot.app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize SQLite database schema
    logger.info("Initializing SQLite short-term memory database...")
    await init_db()

    # Startup: Initialize ChromaDB long-term memory and seed curated attack knowledge
    logger.info("Initializing ChromaDB long-term memory and seeding curated intelligence...")
    from backend.memory.long_term import long_term_memory
    from backend.memory.curated_seed import seed_default_knowledge
    seed_default_knowledge(long_term_memory)

    yield
    # Shutdown logic
    logger.info("Shutting down AI Honeypot application...")


app = FastAPI(
    title="Self-Evolving AI Honeypot API",
    description="Deception backend simulating a Linux environment with LM Studio intelligence integration.",
    version="0.2.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix="/api/v1")


@app.get("/")
async def root():
    return {
        "name": "Self-Evolving AI Honeypot API",
        "version": "0.2.0",
        "status": "online",
        "docs_url": "/docs"
    }


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception at {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error occurred inside simulated shell environment."}
    )
