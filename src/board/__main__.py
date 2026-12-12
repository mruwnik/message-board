import os

import uvicorn

from board.server import Config, create_app

uvicorn.run(
    create_app(Config.from_env()),
    host=os.environ.get("BOARD_HOST", "127.0.0.1"),
    port=int(os.environ.get("BOARD_PORT", "8000")),
)
