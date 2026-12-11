"""SCIM 2.0 ``/Users`` and ``/Groups`` for Pocket ID's provisioning push.

Only what Pocket ID uses: list (startIndex, count, no filter), get, create,
replace and delete. No PATCH, no filters, no bulk, no schema discovery.

Every request must arrive on one of ``POCKETID_SCIM["hosts"]`` (Pocket ID's
internal route to the app, not the public site), carry no ``X-Forwarded-For``
(which Traefik, Cloudflare and most proxies add; a defence in depth, not the
gate), and carry the bearer token, which is the gate. A request on another
allowed host or through a proxy gets the same 404 as a project without SCIM;
a wrong token on the right host gets a 401.
"""

import hmac
import json
from functools import wraps

from django.contrib.auth.decorators import login_not_required
from django.http import Http404, HttpResponse
from django.http.request import split_domain_port
from django.shortcuts import get_object_or_404
from django.views.decorators.csrf import csrf_exempt

from ..models import ScimGroup, ScimUser
from . import service
from .service import ScimError

CONTENT_TYPE = "application/scim+json"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
MAX_COUNT = 1000


def _response(body, status=200, **headers):
    response = HttpResponse(
        b"" if body is None else json.dumps(body),
        status=status,
        content_type=CONTENT_TYPE if body is not None else None,
    )
    for name, value in headers.items():
        response[name.replace("_", "-")] = value
    return response


def _error(status, detail, scim_type=None, **headers):
    body = {"schemas": [ERROR_SCHEMA], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    return _response(body, status, **headers)


def _on_internal_host(request, cfg) -> bool:
    domain, _port = split_domain_port(request.get_host())
    hosts = {split_domain_port(h)[0] or h.lower() for h in cfg["hosts"]}
    return domain in hosts and "HTTP_X_FORWARDED_FOR" not in request.META


def _token_ok(request, cfg) -> bool:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(
        token.strip().encode(), cfg["token"].encode()
    )


def scim_view(methods):
    def decorator(view):
        @login_not_required  # token-gated, for projects using LoginRequiredMiddleware
        @csrf_exempt
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            cfg = service.config()
            if not cfg or not _on_internal_host(request, cfg):
                raise Http404
            if not _token_ok(request, cfg):
                return _error(401, "Bearer token required.", WWW_Authenticate="Bearer")
            if request.method not in methods:
                return _error(
                    405, f"{request.method} is not supported here.", Allow=", ".join(methods)
                )
            body = None
            if request.method in ("POST", "PUT"):
                try:
                    body = json.loads(request.body or b"null")
                except ValueError:
                    return _error(400, "The body is not JSON.", "invalidSyntax")
                if not isinstance(body, dict):
                    return _error(400, "The body must be a JSON object.", "invalidSyntax")
            try:
                return view(request, body, *args, **kwargs)
            except ScimError as exc:
                return _error(exc.status, exc.detail, exc.scim_type)

        return wrapper

    return decorator


def _iso(moment):
    return moment.isoformat().replace("+00:00", "Z")


def user_resource(scim_user: ScimUser) -> dict:
    """The login as SCIM, in the shape Pocket ID sends, so its comparison
    finds nothing to change unless something did."""
    user = scim_user.user
    resource = {
        "schemas": [USER_SCHEMA],
        "id": str(user.pk),
        "externalId": scim_user.external_id,
        "userName": user.get_username(),
    }
    name = {}
    if getattr(user, "first_name", ""):
        name["givenName"] = user.first_name
    if getattr(user, "last_name", ""):
        name["familyName"] = user.last_name
    if name:
        resource["name"] = name
    if scim_user.display_name:
        resource["displayName"] = scim_user.display_name
    resource["active"] = user.is_active
    if getattr(user, "email", ""):
        resource["emails"] = [{"value": user.email, "primary": True}]
    resource["meta"] = {
        "resourceType": "User",
        "created": _iso(scim_user.created_at),
        "lastModified": _iso(scim_user.updated_at),
    }
    return resource


def group_resource(group: ScimGroup) -> dict:
    members = sorted(group.members.filter(pocketid_scim__isnull=False).values_list("pk", flat=True))
    return {
        "schemas": [GROUP_SCHEMA],
        "id": str(group.pk),
        "externalId": group.external_id,
        "displayName": group.display_name,
        "members": [{"value": str(pk)} for pk in members],
        "meta": {
            "resourceType": "Group",
            "created": _iso(group.created_at),
            "lastModified": _iso(group.updated_at),
        },
    }


def _page(request, queryset, to_resource):
    if "filter" in request.GET:
        raise ScimError(400, "Filters are not supported.", "invalidFilter")
    try:
        start = max(int(request.GET.get("startIndex", 1)), 1)
        count = min(max(int(request.GET.get("count", 100)), 0), MAX_COUNT)
    except ValueError:
        raise ScimError(400, "startIndex and count must be integers.", "invalidValue") from None
    total = queryset.count()
    resources = [to_resource(item) for item in queryset[start - 1 : start - 1 + count]]
    return _response(
        {
            "schemas": [LIST_SCHEMA],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": len(resources),
            "Resources": resources,
        }
    )


def _get_scim_user(pk):
    if (user_id := service.parse_id(pk)) is None:
        raise Http404
    return get_object_or_404(ScimUser.objects.select_related("user"), user_id=user_id)


def _get_group(pk):
    if (group_id := service.parse_id(pk)) is None:
        raise Http404
    return get_object_or_404(ScimGroup, pk=group_id)


def _not_found(kind):
    return _error(404, f"No such {kind}.")


@scim_view(("GET", "POST"))
def users(request, body):
    if request.method == "GET":
        return _page(
            request, ScimUser.objects.select_related("user").order_by("user_id"), user_resource
        )
    scim_user = service.create_user(body)
    return _response(user_resource(scim_user), 201)


@scim_view(("GET", "PUT", "DELETE"))
def user(request, body, pk):
    try:
        scim_user = _get_scim_user(pk)
    except Http404:
        return _not_found("user")
    if request.method == "GET":
        return _response(user_resource(scim_user))
    if request.method == "PUT":
        scim_user = service.update_user(scim_user, body)
        scim_user.user.refresh_from_db()
        return _response(user_resource(scim_user))
    service.delete_user(scim_user)
    return _response(None, 204)


@scim_view(("GET", "POST"))
def groups(request, body):
    if request.method == "GET":
        return _page(request, ScimGroup.objects.order_by("pk"), group_resource)
    group = service.create_group(body)
    return _response(group_resource(group), 201)


@scim_view(("GET", "PUT", "DELETE"))
def group(request, body, pk):
    try:
        group = _get_group(pk)
    except Http404:
        return _not_found("group")
    if request.method == "GET":
        return _response(group_resource(group))
    if request.method == "PUT":
        return _response(group_resource(service.update_group(group, body)))
    service.delete_group(group)
    return _response(None, 204)
