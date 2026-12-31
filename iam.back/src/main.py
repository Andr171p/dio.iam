from fastapi import FastAPI


def create_app() -> FastAPI:
    app = FastAPI(title="DIOS IAM", version="0.1.0")

    @app.get("/health/live", include_in_schema=False)
    async def liveness() -> dict[str, str]:
        return {"status": "ok"}

    return app
