from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.memory.relational_db import init_db
from app.api.routes import router as api_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure SQLite tables exist on server startup
    init_db()
    yield


app = FastAPI(
    title="CodeGuard AI — Autonomous DevSecOps Agent",
    description="AI-powered security auditor, exploit verifier, and self-healing patch generator.",
    version="1.0.0",
    lifespan=lifespan,
)

# Allow local React Vite frontend to communicate with backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)


@app.get("/")
def health_check():
    return {"service": "CodeGuard AI", "status": "operational"}