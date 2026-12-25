#!/usr/bin/env python3
"""
AI-NIDS REST API Launcher
Standalone application launcher for nids_api
Runs completely locally without external dependencies or internet
"""

import sys
import os
from pathlib import Path

# Ensure we can import nids_api from the repository src directory
repo_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo_root / "src"))

def main():
    """Launch the NIDS API server."""
    import uvicorn
    from nids_api import app
    
    print("""
╔══════════════════════════════════════════════════════════════╗
║          AI-NIDS REST API — Local Standalone Server          ║
║          Running on: http://localhost:27000                    ║
║          Swagger UI: http://localhost:27000/docs               ║
║          ReDoc: http://localhost:27000/redoc                   ║
╚══════════════════════════════════════════════════════════════╝
""")
    
    uvicorn.run(
        app,
        host=os.getenv("NIDS_API_HOST", "127.0.0.1"),
        port=int(os.getenv('NIDS_API_PORT', '27000')),
        log_level="info",
        access_log=True,
    )

if __name__ == "__main__":
    main()
