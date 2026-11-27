from fastapi import FastAPI

from app.core.logging import configure_logging

configure_logging()

# Docs endpoints disabled: no unneeded surface.
app = FastAPI(title="Security Manager", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
