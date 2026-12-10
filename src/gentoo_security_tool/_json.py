import json
from typing import Any


def loads(data: str | bytes) -> Any:
    """Parse JSON, rejecting lone surrogate escapes that can't be written as UTF-8.

    Raises ValueError (including UnicodeEncodeError) or RecursionError.
    """
    parsed = json.loads(data)
    json.dumps(parsed, ensure_ascii=False).encode()
    return parsed
