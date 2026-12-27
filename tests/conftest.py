import pytest


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    import backend.db as db

    db_path = tmp_path / "privacyguard-test.db"
    monkeypatch.setattr(db, "DB_PATH", db_path)
    yield db_path


@pytest.fixture(autouse=True)
def reset_in_memory_rate_limiter():
    import backend.main as backend_main
    from backend.rate_limit import InMemoryRateLimiter

    limiter = getattr(backend_main, "_rate_limiter", None)
    if isinstance(limiter, InMemoryRateLimiter):
        limiter.close()
    yield
    limiter = getattr(backend_main, "_rate_limiter", None)
    if isinstance(limiter, InMemoryRateLimiter):
        limiter.close()
