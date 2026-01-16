"""Database initialization and session management"""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from src.database.models import Base
from src.config.settings import settings
from loguru import logger
from typing import Generator


def init_database():
    """Initialize the database with all tables"""
    try:
        engine = create_engine(settings.DATABASE_URL)
        Base.metadata.create_all(bind=engine)
        logger.info("✅ Database initialized successfully")
        return engine
    except Exception as e:
        logger.error(f"❌ Database initialization failed: {e}")
        raise


def get_engine():
    """Get database engine"""
    return create_engine(settings.DATABASE_URL)


def get_session_factory():
    """Create a session factory"""
    engine = get_engine()
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return SessionLocal


def get_db() -> Generator[Session, None, None]:
    """Dependency for getting database session"""
    SessionLocal = get_session_factory()
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


if __name__ == "__main__":
    init_database()
