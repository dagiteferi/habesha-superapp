from fastapi import FastAPI

app = FastAPI(title="scoring-service")


@app.get("/health/live")
@app.get("/health/ready")
def health() -> dict[str, str]:
    return {"status": "UP"}
