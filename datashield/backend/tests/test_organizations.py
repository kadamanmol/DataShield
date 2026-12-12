import uuid


def test_create_select_and_list(client, make_account, make_org):
    alice = make_account("alice")
    org = make_org(alice, "Acme Corp")
    assert (
        org["role"] == "owner"
        and org["slug"].startswith("acme-corp-")
        and org["is_synthetic"] is False
    )

    assert (
        client.get(f"/v1/organizations/{org['id']}", headers=alice.headers).json()["id"]
        == org["id"]
    )
    listed = client.get("/v1/organizations", headers=alice.headers).json()
    assert [o["id"] for o in listed] == [org["id"]]

    members = client.get(f"/v1/organizations/{org['id']}/members", headers=alice.headers).json()
    assert [(m["email"], m["role"]) for m in members] == [(alice.email, "owner")]


def test_create_requires_auth_and_valid_name(client, make_account):
    assert client.post("/v1/organizations", json={"name": "Acme"}).status_code == 401
    alice = make_account("alice")
    assert (
        client.post("/v1/organizations", json={"name": "x"}, headers=alice.headers).status_code
        == 422
    )


def test_creation_is_audited(client, make_account, make_org):
    alice = make_account("alice")
    org = make_org(alice)
    logs = client.get(f"/v1/organizations/{org['id']}/audit-logs", headers=alice.headers).json()
    assert [(entry["action"], entry["actor_user_id"]) for entry in logs] == [
        ("organization.created", str(alice.id))
    ]


def test_tenant_isolation_between_organizations(client, make_account, make_org):
    alice, mallory = make_account("alice"), make_account("mallory")
    a_org, m_org = make_org(alice, "Alice Co"), make_org(mallory, "Mallory Co")

    # Mallory sees only her own org
    assert [o["id"] for o in client.get("/v1/organizations", headers=mallory.headers).json()] == [
        m_org["id"]
    ]

    # Every tenant-scoped route returns 404 (not 403: no existence oracle) for a non-member
    base = f"/v1/organizations/{a_org['id']}"
    for method, path, kw in [
        ("get", "", {}),
        ("get", "/members", {}),
        ("get", "/audit-logs", {}),
        ("post", "/members", {"json": {"email": mallory.email, "role": "owner"}}),
    ]:
        r = getattr(client, method)(base + path, headers=mallory.headers, **kw)
        assert r.status_code == 404, (method, path, r.text)

    # ...and the failed attempts changed nothing
    members = client.get(f"{base}/members", headers=alice.headers).json()
    assert [m["email"] for m in members] == [alice.email]


def test_unknown_and_malformed_org_ids_are_404(client, make_account):
    alice = make_account("alice")
    assert client.get(f"/v1/organizations/{uuid.uuid4()}", headers=alice.headers).status_code == 404
    assert client.get("/v1/organizations/not-a-uuid", headers=alice.headers).status_code == 404


def test_header_org_selection_is_verified_against_membership(client, make_account, make_org):
    alice, mallory = make_account("alice"), make_account("mallory")
    org = make_org(alice)
    ok = client.get("/_test/tenant", headers={**alice.headers, "X-Organization-ID": org["id"]})
    assert ok.status_code == 200 and ok.json() == {"organization_id": org["id"], "role": "owner"}

    # A client-supplied org id is only a request: a non-member is refused
    bad = client.get("/_test/tenant", headers={**mallory.headers, "X-Organization-ID": org["id"]})
    assert bad.status_code == 404
    assert client.get("/_test/tenant", headers=alice.headers).status_code == 400  # nothing selected


def test_path_and_header_must_agree(client, make_account, make_org):
    alice = make_account("alice")
    one, two = make_org(alice, "One Org"), make_org(alice, "Two Org")
    r = client.get(
        f"/v1/organizations/{one['id']}", headers={**alice.headers, "X-Organization-ID": two["id"]}
    )
    assert r.status_code == 400


def test_role_based_member_management(client, make_account, make_org):
    owner, admin, analyst, viewer, newbie = (
        make_account(n) for n in ("owner", "admin", "analyst", "viewer", "newbie")
    )
    org = make_org(owner)
    base = f"/v1/organizations/{org['id']}"

    def add(actor, who, role):
        body = {"email": who.email, "role": role}
        return client.post(f"{base}/members", json=body, headers=actor.headers)

    assert add(owner, admin, "admin").status_code == 201
    assert add(owner, analyst, "analyst").status_code == 201
    assert add(owner, viewer, "viewer").status_code == 201

    # Admin can add below their rank but cannot mint admins/owners
    assert add(admin, newbie, "admin").status_code == 403
    assert add(admin, newbie, "owner").status_code == 403
    assert add(admin, newbie, "analyst").status_code == 201

    # Analyst/viewer cannot manage members or read audit logs; they can read org + members
    for low in (analyst, viewer):
        assert add(low, newbie, "viewer").status_code == 403
        assert client.get(f"{base}/audit-logs", headers=low.headers).status_code == 403
        assert client.get(base, headers=low.headers).status_code == 200
        assert client.get(f"{base}/members", headers=low.headers).status_code == 200

    # duplicate / unknown user
    assert add(owner, viewer, "viewer").status_code == 409
    ghost = type("G", (), {"email": "ghost-nobody@example.com"})
    assert add(owner, ghost, "viewer").status_code == 404

    # invalid role rejected by schema
    assert (
        client.post(
            f"{base}/members", json={"email": viewer.email, "role": "root"}, headers=owner.headers
        ).status_code
        == 422
    )

    # the new member sees the org with their role; membership changes were audited
    assert client.get("/v1/organizations", headers=viewer.headers).json()[0]["role"] == "viewer"
    actions = [e["action"] for e in client.get(f"{base}/audit-logs", headers=owner.headers).json()]
    assert actions.count("member.added") == 4 and actions.count("organization.created") == 1
