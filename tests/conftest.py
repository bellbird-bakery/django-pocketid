import pytest

from tests.helpers import configure_pocketid


@pytest.fixture
def user(db, django_user_model):
    return django_user_model.objects.create_user(username="staff", password="pw", role="staff")


@pytest.fixture
def admin_user(db, django_user_model):
    """An app Admin by role, not a Django superuser."""
    return django_user_model.objects.create_user(username="boss", password="pw", role="admin")


@pytest.fixture
def auth_client(client, user):
    client.force_login(user)
    return client


@pytest.fixture
def superuser_client(client, django_user_model):
    root = django_user_model.objects.create_superuser(username="root", password="pw", role="admin")
    client.force_login(root)
    return client


@pytest.fixture
def pocketid(settings):
    configure_pocketid(settings)


@pytest.fixture
def no_pocketid(settings):
    configure_pocketid(settings, enabled=False)
