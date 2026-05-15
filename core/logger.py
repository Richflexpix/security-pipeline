import logging
import os
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

_LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(_LOG_DIR, exist_ok=True)

_FMT = "%(asctime)s | %(levelname)-8s | %(name)-24s | %(message)s"
_DATE = "%Y-%m-%d %H:%M:%S"


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    # Console handler (INFO+)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(logging.Formatter(_FMT, _DATE))
    logger.addHandler(ch)

    # Rotating file handler (DEBUG+, 10 MB × 5 files)
    today = datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d")
    fh = RotatingFileHandler(
        os.path.join(_LOG_DIR, f"pipeline-{today}.log"),
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(_FMT, _DATE))
    logger.addHandler(fh)

    logger.propagate = False
    return logger
