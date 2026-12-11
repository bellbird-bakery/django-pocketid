"""SCIM provisioning from Pocket ID.

The requests are the ones Pocket ID v3.0.0 sent in a live trial (ids and
addresses replaced): list, create the user, create the groups, disable,
move between groups, rename a group, delete.
"""

import json
import logging

import pytest
from allauth.socialaccount.models import SocialAccount
from django.core.management import call_command

from pocketid import links
from pocketid.conf import PROVIDER_ID
from pocketid.models import ScimGroup, ScimUser

pytestmark = pytest.mark.django_db

TOKEN = "t" * 40
HOST = "app-internal"
POCKET_USER = "2202c03b-0000-4000-8000-000000000001"
STAFF_GROUP = "1b21b698-0000-4000-8000-000000000002"
ADMIN_GROUP = "ccdf16b6-0000-4000-8000-000000000003"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"


def user_body(**overrides):
    body = {
        "externalId": POCKET_USER,
        "schemas": [USER_SCHEMA],
        "userName": "testuser",
        "name": {"givenName": "SCIM", "familyName": "Test"},
        "displayName": "SCIM Test",
        "active": True,
        "emails": [{"value": "test@example.com", "primary": True}],
    }
    body.update(overrides)
    return body


def group_body(external_id, name, members):
    return {
        "externalId": external_id,
        "schemas": [GROUP_SCHEMA],
        "displayName": name,
        "members": [{"value": m} for m in members],
    }


@pytest.fixture
def scim(settings):
    settings.POCKETID_SCIM = {
        "token": TOKEN,
        "hosts": [HOST],
        "role_field": "role",
        "role_groups": [(ADMIN_GROUP, "admin"), (STAFF_GROUP, "staff")],
    }


class Pocket:
    """Talks to the endpoint the way Pocket ID does."""

    def __init__(self, client):
        self.client = client

    def _call(self, method, path, body=None, *, token=TOKEN, host=HOST, **extra):
        kwargs = {"HTTP_HOST": host, **extra}
        if token is not None:
            kwargs["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        if body is not None:
            kwargs["data"] = json.dumps(body)
            kwargs["content_type"] = "application/scim+json"
        return getattr(self.client, method)(f"/scim/v2/{path}", **kwargs)

    def get(self, path, **kw):
        return self._call("get", path, **kw)

    def post(self, path, body, **kw):
        return self._call("post", path, body, **kw)

    def put(self, path, body, **kw):
        return self._call("put", path, body, **kw)

    def delete(self, path, **kw):
        return self._call("delete", path, **kw)

    def create_user(self, **overrides):
        response = self.post("Users", user_body(**overrides))
        assert response.status_code == 201, response.content
        return response.json()["id"]

    def create_group(self, external_id, name, members):
        response = self.post("Groups", group_body(external_id, name, members))
        assert response.status_code == 201, response.content
        return response.json()["id"]


@pytest.fixture
def pocket(client, scim):
    return Pocket(client)


def _login(django_user_model, username="testuser"):
    return django_user_model.objects.get(username=username)


def _without(resource, *keys):
    return {k: v for k, v in resource.items() if k not in keys}


# --- Who may call it --------------------------------------------------------------


def test_without_scim_configured_every_route_is_404(client):
    response = client.get("/scim/v2/Users", HTTP_HOST=HOST, HTTP_AUTHORIZATION=f"Bearer {TOKEN}")
    assert response.status_code == 404


def test_the_public_host_gets_404(pocket):
    assert pocket.get("Users", host="testserver").status_code == 404


def test_a_request_through_a_reverse_proxy_gets_404(pocket):
    assert pocket.get("Users", HTTP_X_FORWARDED_FOR="203.0.113.9").status_code == 404


@pytest.mark.parametrize("token", [None, "wrong", TOKEN + "x", ""])
def test_a_missing_or_wrong_token_gets_401(pocket, token):
    response = pocket.get("Users", token=token)
    assert response.status_code == 401
    assert response["WWW-Authenticate"] == "Bearer"
    assert response.json()["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]


def test_patch_is_refused(pocket):
    response = pocket._call("patch", "Users/1", {"Operations": []})
    assert response.status_code == 405


def test_filters_are_refused(pocket):
    response = pocket.get('Users?filter=userName eq "x"')
    assert response.status_code == 400
    assert response.json()["scimType"] == "invalidFilter"


def test_a_body_that_is_not_json_is_refused(pocket):
    response = pocket.client.post(
        "/scim/v2/Users",
        data="nope",
        content_type="application/scim+json",
        HTTP_HOST=HOST,
        HTTP_AUTHORIZATION=f"Bearer {TOKEN}",
    )
    assert response.status_code == 400


# --- The trial, request by request -------------------------------------------------


def test_first_sync_lists_nothing_then_creates_the_user_and_groups(pocket, django_user_model):
    for kind in ("Users", "Groups"):
        listing = pocket.get(f"{kind}?count=1000&startIndex=1")
        assert listing.status_code == 200
        assert listing["Content-Type"] == "application/scim+json"
        assert listing.json()["Resources"] == []
        assert listing.json()["totalResults"] == 0

    response = pocket.post("Users", user_body())
    assert response.status_code == 201
    created = response.json()
    assert _without(created, "id", "meta") == user_body()

    login = _login(django_user_model)
    assert created["id"] == str(login.pk)
    assert (login.first_name, login.last_name, login.email) == ("SCIM", "Test", "test@example.com")
    assert login.is_active
    assert not login.has_usable_password()
    assert links.linked_uid(login) == POCKET_USER

    pocket.create_group(STAFF_GROUP, "SCIM POC 2", [])
    admin = pocket.create_group(ADMIN_GROUP, "SCIM POC", [created["id"]])
    login.refresh_from_db()
    assert login.role == "admin"
    assert pocket.get(f"Groups/{admin}").json()["members"] == [{"value": created["id"]}]


def test_what_the_app_returns_matches_what_pocket_id_sent(pocket):
    """Pocket ID compares content and resends anything that differs, so the
    listing must echo each field as it was sent."""
    pocket.create_user()
    pocket.create_group(ADMIN_GROUP, "SCIM POC", [])
    (user,) = pocket.get("Users").json()["Resources"]
    (group,) = pocket.get("Groups").json()["Resources"]
    assert _without(user, "id", "meta") == user_body()
    assert _without(group, "id", "meta") == group_body(ADMIN_GROUP, "SCIM POC", [])


def test_empty_name_and_email_are_left_out_as_pocket_id_leaves_them(pocket):
    body = user_body(name={}, emails=[])
    del body["name"], body["emails"]
    del body["displayName"]
    response = pocket.post("Users", body)
    assert _without(response.json(), "id", "meta") == body


def test_disabling_deactivates_the_login_and_keeps_it(pocket, django_user_model):
    uid = pocket.create_user()
    response = pocket.put(f"Users/{uid}", user_body(active=False))
    assert response.status_code == 200
    assert response.json()["active"] is False
    login = _login(django_user_model)
    assert not login.is_active
    assert ScimUser.objects.filter(user=login).exists()


def test_a_deactivated_login_is_signed_out_on_its_next_request(pocket, client, django_user_model):
    uid = pocket.create_user()
    login = _login(django_user_model)
    client.force_login(login)
    assert client.get("/").status_code == 200

    pocket.put(f"Users/{uid}", user_body(active=False))

    response = client.get("/")
    assert response.status_code == 302
    assert response.url.startswith("/accounts/login/")


def test_re_enabling_reactivates(pocket, django_user_model):
    uid = pocket.create_user()
    pocket.put(f"Users/{uid}", user_body(active=False))
    pocket.put(f"Users/{uid}", user_body(active=True))
    assert _login(django_user_model).is_active


def test_moving_between_groups_changes_the_role(pocket, django_user_model):
    uid = pocket.create_user()
    staff = pocket.create_group(STAFF_GROUP, "Staff", [])
    admin = pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    assert _login(django_user_model).role == "admin"

    # As in the trial: the new group is updated, then the old one emptied.
    pocket.put(f"Groups/{staff}", group_body(STAFF_GROUP, "Staff", [uid]))
    assert _login(django_user_model).role == "admin"  # in both: the first listed wins
    pocket.put(f"Groups/{admin}", group_body(ADMIN_GROUP, "Admin", []))
    assert _login(django_user_model).role == "staff"


def test_a_move_that_empties_the_old_group_first_ends_on_the_new_role(pocket, django_user_model):
    """Pocket ID may empty the old group first: the login keeps working, at
    the default role for that moment."""
    uid = pocket.create_user()
    staff = pocket.create_group(STAFF_GROUP, "Staff", [uid])
    admin = pocket.create_group(ADMIN_GROUP, "Admin", [])

    pocket.put(f"Groups/{staff}", group_body(STAFF_GROUP, "Staff", []))
    login = _login(django_user_model)
    assert (login.role, login.is_active) == ("staff", True)

    pocket.put(f"Groups/{admin}", group_body(ADMIN_GROUP, "Admin", [uid]))
    assert _login(django_user_model).role == "admin"


def test_renaming_a_group_changes_nobodys_role(pocket, django_user_model):
    uid = pocket.create_user()
    admin = pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    response = pocket.put(f"Groups/{admin}", group_body(ADMIN_GROUP, "Admins renamed", [uid]))
    assert response.json()["displayName"] == "Admins renamed"
    assert ScimGroup.objects.get(external_id=ADMIN_GROUP).display_name == "Admins renamed"
    assert _login(django_user_model).role == "admin"


def test_deleting_the_user_deactivates_the_login_and_keeps_its_link(pocket, django_user_model):
    uid = pocket.create_user()
    admin = pocket.create_group(ADMIN_GROUP, "Admin", [uid])

    assert pocket.delete(f"Users/{uid}").status_code == 204
    # Then, as in the trial, the group is emptied.
    pocket.put(f"Groups/{admin}", group_body(ADMIN_GROUP, "Admin", []))

    login = _login(django_user_model)
    assert not login.is_active
    assert pocket.get("Users").json()["Resources"] == []
    assert SocialAccount.objects.filter(user=login, provider=PROVIDER_ID).exists()
    assert pocket.delete(f"Users/{uid}").status_code == 404  # Pocket ID counts this as done


def test_adding_a_deleted_person_back_brings_back_the_same_login(pocket, django_user_model):
    uid = pocket.create_user()
    pocket.delete(f"Users/{uid}")
    again = pocket.create_user()
    assert again == uid
    assert _login(django_user_model).is_active


def test_pocket_id_decides_the_username_name_and_email(pocket, django_user_model):
    uid = pocket.create_user()
    pocket.put(
        f"Users/{uid}",
        user_body(userName="renamed", name={"givenName": "New", "familyName": "Name"}),
    )
    login = django_user_model.objects.get(pk=uid)
    assert (login.username, login.first_name, login.last_name) == ("renamed", "New", "Name")


def test_externalid_cannot_change(pocket):
    uid = pocket.create_user()
    response = pocket.put(f"Users/{uid}", user_body(externalId="someone-else"))
    assert response.status_code == 400
    assert response.json()["scimType"] == "mutability"


def test_pagination(pocket):
    for n in range(3):
        pocket.create_user(externalId=f"ext-{n}", userName=f"user{n}")
    page = pocket.get("Users?startIndex=2&count=1").json()
    assert (page["totalResults"], page["startIndex"], page["itemsPerPage"]) == (3, 2, 1)
    assert page["Resources"][0]["userName"] == "user1"


def test_trailing_slashes_are_accepted(pocket):
    uid = pocket.create_user()
    assert pocket.get("Users/").status_code == 200
    assert pocket.get(f"Users/{uid}/").status_code == 200


# --- Existing logins -----------------------------------------------------------


def test_a_login_already_linked_by_hand_is_the_one_provisioned(pocket, user):
    links.set_link(user, POCKET_USER)
    uid = pocket.create_user()
    assert uid == str(user.pk)


def test_an_unlinked_login_is_adopted_by_username_once(pocket, user, caplog):
    with caplog.at_level(logging.WARNING, logger="pocketid.scim"):
        uid = pocket.create_user(userName="staff")
    assert uid == str(user.pk)
    assert links.linked_uid(user) == POCKET_USER
    assert "SCIM adopted login staff" in caplog.text


def test_a_login_linked_to_someone_else_is_not_adopted(pocket, user):
    links.set_link(user, "another-pocket-user")
    response = pocket.post("Users", user_body(userName="staff"))
    assert response.status_code == 409
    assert links.linked_uid(user) == "another-pocket-user"


@pytest.mark.parametrize("flag", ["is_superuser", "is_staff"])
def test_a_superuser_or_staff_login_is_never_taken_over_by_username(pocket, user, flag):
    setattr(user, flag, True)
    user.save()
    response = pocket.post("Users", user_body(userName="staff"))
    assert response.status_code == 409
    assert "link it" in response.json()["detail"]
    assert links.linked_uid(user) == ""


@pytest.fixture
def no_adoption(settings, scim):
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "adopt_by_username": False}


def test_with_adoption_off_an_ordinary_login_is_never_taken_over(pocket, user, no_adoption):
    # A customer's login, say, in an app where ordinary logins are not all staff.
    response = pocket.post(
        "Users", user_body(userName="STAFF", emails=[{"value": "new@example.com", "primary": True}])
    )
    assert response.status_code == 409
    assert "does not adopt" in response.json()["detail"]
    user.refresh_from_db()
    assert (user.username, user.is_active, links.linked_uid(user)) == ("staff", True, "")
    assert user.email != "new@example.com"
    assert not ScimUser.objects.exists()


def test_with_adoption_off_a_linked_login_and_a_new_one_still_provision(
    pocket, user, django_user_model, no_adoption
):
    links.set_link(user, POCKET_USER)
    assert pocket.create_user() == str(user.pk)
    other = "2202c03b-0000-4000-8000-0000000000ff"
    uid = pocket.create_user(externalId=other, userName="newcomer")
    assert links.linked_uid(django_user_model.objects.get(pk=uid)) == other


def test_superuser_and_staff_flags_are_never_changed(pocket, user):
    user.is_superuser = user.is_staff = True
    user.save()
    links.set_link(user, POCKET_USER)
    uid = pocket.create_user()
    pocket.put(f"Users/{uid}", user_body(active=False))
    user.refresh_from_db()
    assert (user.is_superuser, user.is_staff, user.is_active) == (True, True, False)


def test_renaming_onto_another_logins_username_is_refused(pocket, user):
    uid = pocket.create_user()
    response = pocket.put(f"Users/{uid}", user_body(userName="STAFF"))
    assert response.status_code == 409


def test_an_invalid_username_is_refused(pocket):
    response = pocket.post("Users", user_body(userName="has spaces!"))
    assert response.status_code == 400


# --- Groups ----------------------------------------------------------------------


def test_an_unknown_member_is_skipped_and_logged_not_failed(pocket, caplog):
    uid = pocket.create_user()
    with caplog.at_level(logging.WARNING, logger="pocketid.scim"):
        response = pocket.post("Groups", group_body(ADMIN_GROUP, "Admin", [uid, "99999", "x"]))
    assert response.status_code == 201
    assert response.json()["members"] == [{"value": uid}]
    assert "skipped unknown member 99999" in caplog.text


def test_a_login_not_provisioned_by_scim_cannot_be_put_in_a_group(pocket, user):
    response = pocket.post("Groups", group_body(ADMIN_GROUP, "Admin", [str(user.pk)]))
    assert response.json()["members"] == []
    user.refresh_from_db()
    assert user.role == "staff"


def test_deleting_a_group_recomputes_its_members(pocket, django_user_model):
    uid = pocket.create_user()
    pocket.create_group(STAFF_GROUP, "Staff", [uid])
    admin = pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    assert pocket.delete(f"Groups/{admin}").status_code == 204
    assert _login(django_user_model).role == "staff"


def test_an_unmapped_group_changes_no_role(pocket, django_user_model):
    uid = pocket.create_user()
    pocket.create_group("some-other-group", "Other", [uid])
    assert _login(django_user_model).role == "staff"


def test_without_role_mapping_groups_never_change_a_role(pocket, settings, django_user_model):
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_field": None, "role_groups": []}
    uid = pocket.create_user()
    pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    assert _login(django_user_model).role == "staff"


# --- The user admin and sign-in ------------------------------------------------------


@pytest.mark.parametrize(
    "field", ["pocketid_uid", "username", "first_name", "last_name", "email", "is_active", "role"]
)
def test_the_admin_locks_what_pocket_id_decides(pocket, superuser_client, field):
    """An unticked Active would come back on Pocket ID's next sync, so it is
    locked: someone is disabled in Pocket ID."""
    uid = pocket.create_user()
    form = superuser_client.get(f"/admin/testapp/user/{uid}/change/").context["adminform"].form
    assert form.fields[field].disabled
    assert "Managed in Pocket ID" in form.fields[field].help_text


def test_the_admin_leaves_the_rest_of_a_provisioned_login_editable(pocket, superuser_client):
    uid = pocket.create_user()
    form = superuser_client.get(f"/admin/testapp/user/{uid}/change/").context["adminform"].form
    assert not form.fields["is_staff"].disabled
    assert not form.fields["is_superuser"].disabled


def test_roles_stay_editable_when_they_do_not_come_from_pocket_id(
    pocket, settings, superuser_client
):
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_field": None, "role_groups": []}
    uid = pocket.create_user()
    form = superuser_client.get(f"/admin/testapp/user/{uid}/change/").context["adminform"].form
    assert not form.fields["role"].disabled


def test_the_admin_leaves_an_unprovisioned_login_editable(pocket, superuser_client, user):
    form = superuser_client.get(f"/admin/testapp/user/{user.pk}/change/").context["adminform"].form
    managed = ("pocketid_uid", "username", "first_name", "last_name", "email", "is_active", "role")
    assert not any(form.fields[name].disabled for name in managed)


def test_a_provisioned_login_signs_in_with_its_passkey(pocket, django_user_model):
    """The SCIM link is the sign-in link: no ID is pasted anywhere."""
    pocket.create_user()
    login = _login(django_user_model)
    assert SocialAccount.objects.get(provider=PROVIDER_ID, uid=POCKET_USER).user == login


def test_disable_passwords_counts_provisioned_logins_as_linked(pocket, user, admin_user):
    from django.core.management import CommandError

    # staff is adopted (it keeps its password); boss is unlinked.
    pocket.create_user(userName="staff")
    with pytest.raises(CommandError, match="boss"):
        call_command("disable_passwords", "--commit")

    admin_user.is_active = False
    admin_user.save()
    call_command("disable_passwords", "--commit")
    user.refresh_from_db()
    assert not user.has_usable_password()


# --- The settings check ------------------------------------------------------------


def test_the_check_refuses_bad_role_settings(settings):
    from pocketid.checks import check_scim_settings

    settings.POCKETID_SCIM = {
        "token": TOKEN,
        "hosts": [HOST],
        "role_field": "role",
        "role_groups": [(ADMIN_GROUP, "superhero")],
    }
    assert [e.id for e in check_scim_settings(None)] == ["pocketid.E002"]
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_field": "nope"}
    assert [e.id for e in check_scim_settings(None)] == ["pocketid.E001"]


def test_the_check_needs_the_scim_hosts_allowed(settings, scim):
    from pocketid.checks import check_scim_settings

    assert check_scim_settings(None) == []
    settings.ALLOWED_HOSTS = ["testserver"]
    assert [e.id for e in check_scim_settings(None)] == ["pocketid.E003"]


# --- From review: adoption, demotion, reconciliation, input -------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"is_active": False},
        {"role": "admin"},
        {"is_superuser": True},
        {"is_staff": True},
    ],
    ids=["deactivated", "app-admin", "superuser", "staff"],
)
def test_only_an_ordinary_active_login_is_adopted_by_username(pocket, user, change):
    """A leaver's or an Admin's login is never handed to a new person who
    happens to get the same username in Pocket ID."""
    for name, value in change.items():
        setattr(user, name, value)
    user.save()
    response = pocket.post("Users", user_body(userName="staff"))
    assert response.status_code == 409
    assert "link it" in response.json()["detail"]
    user.refresh_from_db()
    assert links.linked_uid(user) == ""
    for name, value in change.items():
        assert getattr(user, name) == value


def test_an_adopted_login_keeps_its_password_until_the_cutover(pocket, user):
    pocket.create_user(userName="staff")
    user.refresh_from_db()
    assert user.has_usable_password()


def test_leaving_every_mapped_group_falls_back_to_the_default_role(
    pocket, settings, django_user_model
):
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_groups": [(ADMIN_GROUP, "admin")]}
    uid = pocket.create_user()
    admin = pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    assert _login(django_user_model).role == "admin"
    pocket.put(f"Groups/{admin}", group_body(ADMIN_GROUP, "Admin", []))
    assert _login(django_user_model).role == "staff"


def test_moving_to_an_unmapped_group_falls_back_to_the_default_role(pocket, django_user_model):
    uid = pocket.create_user()
    admin = pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    pocket.create_group("unmapped", "Other", [uid])
    pocket.put(f"Groups/{admin}", group_body(ADMIN_GROUP, "Admin", []))
    assert _login(django_user_model).role == "staff"


def test_apply_roles_command_catches_up_after_a_mapping_change(pocket, settings, django_user_model):
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_groups": [(STAFF_GROUP, "staff")]}
    uid = pocket.create_user()
    pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    assert _login(django_user_model).role == "staff"

    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_groups": [(ADMIN_GROUP, "admin")]}
    call_command("pocketid_scim_apply_roles")
    assert _login(django_user_model).role == "admin"


def test_a_user_update_also_recomputes_the_role(pocket, settings, django_user_model):
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_groups": []}
    uid = pocket.create_user()
    pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    settings.POCKETID_SCIM = {**settings.POCKETID_SCIM, "role_groups": [(ADMIN_GROUP, "admin")]}
    pocket.put(f"Users/{uid}", user_body(displayName="Changed"))
    assert _login(django_user_model).role == "admin"


def test_someone_added_back_gets_the_role_of_their_new_groups(pocket, django_user_model):
    uid = pocket.create_user()
    pocket.create_group(ADMIN_GROUP, "Admin", [uid])
    pocket.delete(f"Users/{uid}")
    assert pocket.create_user() == uid
    assert _login(django_user_model).role == "staff"


@pytest.mark.parametrize("bad", ["²", "١", "-1", "1.0", " 1"])
def test_odd_ids_are_not_found_rather_than_errors(pocket, bad):
    assert pocket.get(f"Users/{bad}").status_code == 404
    assert pocket.get(f"Groups/{bad}").status_code == 404


def test_odd_member_ids_are_skipped(pocket):
    uid = pocket.create_user()
    response = pocket.post("Groups", group_body(ADMIN_GROUP, "Admin", [uid, "²", "١"]))
    assert response.status_code == 201
    assert response.json()["members"] == [{"value": uid}]


@pytest.mark.parametrize(
    "overrides",
    [
        {"name": {"givenName": 5}},
        {"emails": [{"value": 5, "primary": True}]},
        {"emails": ["x@example.com"]},
        {"userName": 7},
        {"active": "yes"},
        {"externalId": ""},
    ],
)
def test_malformed_users_are_refused_not_errors(pocket, overrides):
    assert pocket.post("Users", user_body(**overrides)).status_code == 400


@pytest.mark.parametrize(
    "overrides",
    [
        {"emails": [{"value": "a" * 250 + "@example.com", "primary": True}]},
        {"name": {"givenName": "x" * 151}},
        {"displayName": "x" * 256},
        {"externalId": "x" * 256},
    ],
)
def test_values_too_long_are_refused_not_cut_short(pocket, overrides):
    """A shortened value would differ from Pocket ID's on every sync."""
    response = pocket.post("Users", user_body(**overrides))
    assert response.status_code == 400
    assert "longer than" in response.json()["detail"]


def test_a_group_name_too_long_is_refused(pocket):
    assert pocket.post("Groups", group_body(ADMIN_GROUP, "x" * 256, [])).status_code == 400


def test_a_port_on_the_host_still_matches(pocket):
    assert pocket.get("Users", host=f"{HOST}:8000").status_code == 200


def test_routes_are_exempt_from_login_required_middleware():
    from pocketid.scim import views

    for view in (views.users, views.user, views.groups, views.group):
        assert view.login_required is False
