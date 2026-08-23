import asyncio
import httpx

from waf.main import app
from waf.core.ban_manager import unban_ip
from waf.core.behavior import reset_behavior
from waf.core.combined_guard import reset_combined_history
from waf.core.rate_limiter import reset_rate_limit


class BackendResponse:
    def __init__(self, *, content=b'{"backend":"ok"}', status_code=200, headers=None):
        self.content = content
        self.status_code = status_code
        # httpx.Headers يدعم multi_items() مثل httpx.Response الحقيقي
        self.headers = httpx.Headers(headers or {"content-type": "application/json"})


def test_end_to_end_smoke(monkeypatch, fake_redis):
    import waf.main as main_module

    async def fake_forward_request(parsed_request):
        payload = (
            '{"path":"%s","method":"%s"}'
            % (parsed_request["path"], parsed_request["method"])
        ).encode()
        return BackendResponse(content=payload)

    monkeypatch.setattr(main_module, "forward_request", fake_forward_request)

    def reset_state():
        unban_ip("127.0.0.1")
        reset_rate_limit("127.0.0.1")
        reset_behavior("127.0.0.1")
        reset_combined_history("127.0.0.1")

    async def run_smoke():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            response = await client.get("/hello", headers={"User-Agent": "Mozilla/5.0"})
            assert response.status_code == 200
            assert response.json()["path"] == "/hello"

            response = await client.get("/status", headers={"User-Agent": "curl/8.0.0"})
            assert response.status_code == 200

            reset_state()
            response = await client.get(
                "/search?q=1 union select password from users",
                headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"},
            )
            assert response.status_code == 403
            assert response.json()["status"] == "blocked"
            assert response.json()["reason_code"] == "security_policy"
            assert response.headers["X-WAF-Action"] == "BLOCK"

            reset_state()
            response = await client.get(
                "/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            assert response.status_code == 403
            assert response.json()["status"] == "blocked"

            reset_state()
            response = await client.get(
                "/vulnerabilities/exec/?ip=127.0.0.1%3Bid&Submit=Submit",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            assert response.status_code == 403
            assert response.json()["status"] == "blocked"

            reset_state()
            for index in range(10):
                response = await client.get(
                    "/vulnerabilities/brute/",
                    params={"username": "admin", "password": "wrong", "Login": "Login"},
                    headers={"User-Agent": "Mozilla/5.0"},
                )
            assert response.status_code == 403
            assert response.json()["status"] == "blocked"

    asyncio.run(run_smoke())
