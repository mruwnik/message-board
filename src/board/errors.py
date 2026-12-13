from typing import Literal

Code = Literal["not_found", "forbidden", "conflict", "bad_request", "unauthorized", "replaced"]


class BoardError(Exception):
    def __init__(self, code: Code, message: str = ""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
