from fastapi import Request


async def parse_request(request: Request):
    body = await request.body()

    parsed = {
        "method": request.method,
        "path": request.url.path,
        "query": request.url.query,
        "headers": dict(request.headers),
        "body": body,
    }

    return parsed
