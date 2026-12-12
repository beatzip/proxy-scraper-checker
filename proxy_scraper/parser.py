"""Parse proxy entries out of arbitrary text or JSON payloads."""
from __future__ import annotations

from ._parser_frag1 import SRC as _S1
from ._parser_frag2 import SRC as _S2
from ._parser_frag3 import SRC as _S3

exec(_S1 + _S2 + _S3, globals())
del _S1, _S2, _S3
