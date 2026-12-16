from sqlalchemy import create_engine  # type: ignore[import-not-found]
from sqlalchemy.orm import DeclarativeBase, sessionmaker  # type: ignore[import-not-found]

from app.config import DATABASE_URL

class Base (DeclarativeBase):
    pass
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread":False},
)

SessionLocal = sessionmaker(
    bind = engine,
    autoflush=False,
    autocommit=False,
)

def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()