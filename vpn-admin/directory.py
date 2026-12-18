"""Baca daftar user dan group dari Microsoft Graph (Entra ID) dan LDAP. Hanya membaca, tidak mengubah apa pun."""
import ssl

import requests

T = 20
GRAPH = "https://graph.microsoft.com/v1.0"
CAP = 5000


def graph_token(tenant, client_id, secret):
    r = requests.post(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", timeout=T,
                      data={"grant_type": "client_credentials", "client_id": client_id,
                            "client_secret": secret, "scope": "https://graph.microsoft.com/.default"})
    if r.status_code != 200:
        try:
            msg = r.json().get("error_description", "")
        except ValueError:
            msg = r.text
        raise RuntimeError(f"Token Microsoft gagal ({r.status_code}): {msg[:160]}")
    return r.json()["access_token"]


def _pages(token, url):
    out = []
    while url and len(out) < CAP:
        r = requests.get(url, timeout=T, headers={"Authorization": "Bearer " + token, "ConsistencyLevel": "eventual"})
        if r.status_code == 403:
            raise RuntimeError("Graph menolak (403). Di App registration beri permission User.Read.All dan "
                               "Group.Read.All (tipe Application), lalu klik Grant admin consent.")
        if r.status_code != 200:
            raise RuntimeError(f"Graph error {r.status_code}: {r.text[:160]}")
        j = r.json()
        out += j.get("value", [])
        url = j.get("@odata.nextLink")
    return out


def azure_groups(token):
    rows = _pages(token, f"{GRAPH}/groups?$select=id,displayName&$top=500")
    return sorted(({"id": g["id"], "name": g.get("displayName") or g["id"]} for g in rows),
                  key=lambda g: g["name"].lower())


def azure_members(token, gid):
    rows = _pages(token, f"{GRAPH}/groups/{gid}/transitiveMembers/microsoft.graph.user"
                         "?$select=id,displayName,mail,userPrincipalName,accountEnabled&$top=500&$count=true")
    out = {}
    for u in rows:
        email = (u.get("mail") or "").strip().lower()
        if "@" not in email:
            upn = (u.get("userPrincipalName") or "").strip().lower()
            email = upn if "@" in upn and "#ext#" not in upn else ""
        if email:
            out[email] = {"name": u.get("displayName") or email.split("@")[0], "email": email,
                          "enabled": u.get("accountEnabled") is not False}
    return sorted(out.values(), key=lambda m: m["email"])


# ---- LDAP ----
def _conn(url, bind_dn, pw):
    import ldap3
    srv = ldap3.Server(url, get_info=ldap3.NONE, connect_timeout=10, tls=ldap3.Tls(validate=ssl.CERT_REQUIRED))
    return ldap3.Connection(srv, user=bind_dn, password=pw, auto_bind=True, receive_timeout=T,
                            raise_exceptions=True)


def _one(v):
    if isinstance(v, (list, tuple)):
        v = v[0] if v else ""
    return str(v or "").strip()


def _search(conn, base, flt, attrs):
    import ldap3
    out = []
    for e in conn.extend.standard.paged_search(base, flt, search_scope=ldap3.SUBTREE, attributes=attrs,
                                               paged_size=500, generator=True):
        if e.get("type") == "searchResEntry":
            out.append(e)
        if len(out) >= CAP:
            break
    return out


def ldap_users(cfg, pw, user_filter=""):
    """cfg: type (ad/openldap), url, bind_dn, users_dn. user_filter: filter tambahan (sudah di-escape)."""
    ad = cfg.get("type") == "ad"
    cls = "(objectClass=person)(objectClass=organizationalPerson)(objectClass=user)" if ad \
        else "(objectClass=inetOrgPerson)(objectClass=organizationalPerson)"
    flt = f"(&{cls}(mail=*){user_filter or ''})"
    conn = _conn(cfg["url"], cfg["bind_dn"], pw)
    try:
        rows = _search(conn, cfg["users_dn"], flt, ["mail", "displayName", "cn", "sAMAccountName", "uid", "userAccountControl"])
    finally:
        conn.unbind()
    out = {}
    for e in rows:
        a = e.get("attributes", {})
        email = _one(a.get("mail")).lower()
        if "@" not in email:
            continue
        try:
            disabled = bool(int(_one(a.get("userAccountControl")) or 0) & 2)
        except ValueError:
            disabled = False
        out[email] = {"name": _one(a.get("displayName")) or _one(a.get("cn")) or email.split("@")[0],
                      "email": email, "account": _one(a.get("sAMAccountName")) or _one(a.get("uid")),
                      "enabled": not disabled}
    return sorted(out.values(), key=lambda m: m["email"])


def ldap_groups(cfg, pw):
    ad = cfg.get("type") == "ad"
    parts = [p.strip() for p in cfg["users_dn"].split(",") if p.strip().lower().startswith("dc=")]
    base = ",".join(parts) or cfg["users_dn"]
    flt = "(objectClass=group)" if ad else "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))"
    conn = _conn(cfg["url"], cfg["bind_dn"], pw)
    try:
        rows = _search(conn, base, flt, ["cn"])
    finally:
        conn.unbind()
    return sorted(({"name": _one(e.get("attributes", {}).get("cn")) or e["dn"], "dn": e["dn"]} for e in rows),
                  key=lambda g: g["name"].lower())
