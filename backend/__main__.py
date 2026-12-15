"""`python -m backend` starts the server. Binds to localhost only; set SCANNER_HOST=0.0.0.0 to expose it
(and SCANNER_ALLOWED_HOSTS=your-lan-ip so the Host-header check lets you in). There is no login, so think first."""
import os
import uvicorn

if __name__ == "__main__":
    uvicorn.run("backend.main:app",
                host=os.environ.get("SCANNER_HOST", "127.0.0.1"),
                port=int(os.environ.get("SCANNER_PORT", "8000")),
                reload=os.environ.get("SCANNER_RELOAD") == "1")
