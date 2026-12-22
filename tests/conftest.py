import pytest

from todoapp import create_app


@pytest.fixture
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "DATABASE": str(tmp_path / "test.sqlite3"),
            "COOKIE_SECURE": False,
            "ARGON2_TIME_COST": 1,
            "ARGON2_MEMORY_COST": 8192,
            "ARGON2_PARALLELISM": 1,
            "SESSION_HOURS": 1,
            "ANON_SESSION_MINUTES": 1,
        }
    )


@pytest.fixture
def client(app):
    return app.test_client()
