from fastapi import FastAPI, Request

app = FastAPI(title="Mock Backend")


@app.get("/health")
async def health():
    return {"backend": "ok"}


@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
)
async def echo(request: Request, path: str):
    content_type = request.headers.get("content-type", "")
    body = await request.body()
    body_text = body.decode(errors="ignore")

    return {
        "method": request.method,
        "path": f"/{path}",
        "query": request.url.query,
        "content_type": content_type,
        "body_text": body_text,
        "headers": {
            "user-agent": request.headers.get("user-agent", ""),
            "authorization": request.headers.get("authorization", ""),
            "x-forwarded-host": request.headers.get("x-forwarded-host", ""),
        },
    }
