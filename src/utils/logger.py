"""
Logging configuration.
"""

from loguru import logger
import sys
import os


def setup_logger(log_level: str = "INFO", log_file: str = "logs/scanner.log"):
    """Configure application logging."""
    
    logger.remove()
    
    os.makedirs(os.path.dirname(log_file), exist_ok=True)
    
    logger.add(
        sys.stderr,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        level=log_level,
        colorize=True
    )
    
    logger.add(
        log_file,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        level=log_level,
        rotation="100 MB",
        retention="30 days",
        compression="zip"
    )
    
    logger.add(
        "logs/errors.log",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        level="ERROR",
        rotation="50 MB",
        retention="60 days"
    )
    
    logger.info("Logger initialized")
    return logger


log = setup_logger()
