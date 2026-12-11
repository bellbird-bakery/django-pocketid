"""The user admin's Pocket ID user ID field, Passkey column and filter."""

import pytest
from allauth.socialaccount.models import SocialAccount

from pocketid import links

pytestmark = pytest.mark.django_db

SUB = "8f1d2c3b-0000-4000-8000-000000000001"


@pytest.fixture
def superuser_client(client, django_user_model):
    root = django_user_model.objects.create_superuser(username="root", password="pw", role="admin")
    client.force_login(root)
    return client


def _change(client, user, **overrides):
    data = {
        "username": user.username,
        "first_name": user.first_name,
        "last_name": user.last_name,
        "email": user.email,
        "role": user.role,
        "is_active": "on",
        "date_joined_0": "2026-01-01",
        "date_joined_1": "00:00:00",
        "pocketid_uid": "",
        **overrides,
    }
    return client.post(f"/admin/testapp/user/{user.pk}/change/", data)


def test_change_form_sets_the_link(superuser_client, user):
    response = _change(superuser_client, user, pocketid_uid=f"  {SUB}  ")
    assert response.status_code == 302
    assert links.linked_uid(user) == SUB


def test_change_form_shows_and_clears_the_link(superuser_client, user):
    links.set_link(user, SUB)
    page = superuser_client.get(f"/admin/testapp/user/{user.pk}/change/").content.decode()
    assert f'value="{SUB}"' in page

    _change(superuser_client, user, pocketid_uid="")

    assert links.linked_uid(user) == ""


def test_change_form_refuses_an_id_linked_to_another_login(superuser_client, user, admin_user):
    links.set_link(admin_user, SUB)
    response = _change(superuser_client, user, pocketid_uid=SUB)
    assert response.status_code == 200
    assert "already linked to boss" in response.content.decode()
    assert links.linked_uid(user) == ""


def test_add_form_links_a_new_login_and_keeps_its_password(superuser_client, django_user_model):
    response = superuser_client.post(
        "/admin/testapp/user/add/",
        {
            "username": "newbie",
            "usable_password": "true",
            "password1": "a-long-Passw0rd!",
            "password2": "a-long-Passw0rd!",
            "role": "staff",
            "pocketid_uid": SUB,
        },
    )
    assert response.status_code == 302
    newbie = django_user_model.objects.get(username="newbie")
    assert links.linked_uid(newbie) == SUB
    assert newbie.check_password("a-long-Passw0rd!")


def test_changelist_shows_and_filters_who_is_linked(superuser_client, user, admin_user):
    links.set_link(user, SUB)
    page = superuser_client.get("/admin/testapp/user/").content.decode()
    assert "Passkey" in page

    linked = superuser_client.get("/admin/testapp/user/?passkey=linked").content.decode()
    unlinked = superuser_client.get("/admin/testapp/user/?passkey=unlinked").content.decode()
    assert ">staff<" in linked and ">boss<" not in linked
    assert ">boss<" in unlinked and ">staff<" not in unlinked


def test_set_link_moves_and_never_duplicates(user):
    links.set_link(user, SUB)
    links.set_link(user, SUB)
    links.set_link(user, "another-sub")
    assert list(SocialAccount.objects.values_list("uid", flat=True)) == ["another-sub"]
