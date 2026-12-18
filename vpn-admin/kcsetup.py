"""Konfigurasi Keycloak otomatis lewat Admin REST API. Semua langkah idempotent (aman diulang)."""
import re
import xml.etree.ElementTree as ET

import requests

T = 15


class KC:
    def __init__(self, base, admin_user, admin_pass, realm="vpn"):
        self.base, self.realm = base.rstrip("/"), realm
        self.u, self.p = admin_user, admin_pass
        self.h = {}

    def login(self):
        r = requests.post(f"{self.base}/realms/master/protocol/openid-connect/token", timeout=T,
                          data={"grant_type": "password", "client_id": "admin-cli",
                                "username": self.u, "password": self.p})
        r.raise_for_status()
        self.h = {"Authorization": "Bearer " + r.json()["access_token"]}

    def req(self, m, path, ok=(200, 201, 204), **kw):
        r = requests.request(m, f"{self.base}/admin/realms{path}", headers=self.h, timeout=T, **kw)
        if r.status_code not in ok:
            raise RuntimeError(f"{m} {path} -> {r.status_code}: {r.text[:200]}")
        return r

    def realm_path(self, p=""):
        return f"/{self.realm}{p}"

    # ---- langkah ----
    def ensure_realm(self):
        if self.req("GET", self.realm_path(), ok=(200, 404)).status_code == 200:
            return "realm sudah ada"
        self.req("POST", "", json={"realm": self.realm, "enabled": True, "sslRequired": "external",
                                   "registrationAllowed": False, "loginWithEmailAllowed": True,
                                   "duplicateEmailsAllowed": False, "resetPasswordAllowed": False,
                                   "rememberMe": False,
                                   "ssoSessionIdleTimeout": 60, "ssoSessionMaxLifespan": 180})
        return "realm dibuat"

    def ensure_first_login_flow(self):
        flows = self.req("GET", self.realm_path("/authentication/flows")).json()
        alias = "vpn-existing-only"
        if not any(f["alias"] == alias for f in flows):
            self.req("POST", self.realm_path("/authentication/flows"),
                     json={"alias": alias, "providerId": "basic-flow", "topLevel": True, "builtIn": False,
                           "description": "Hanya email yang sudah terdaftar boleh masuk"})
        ex = self.req("GET", self.realm_path(f"/authentication/flows/{alias}/executions")).json()
        have = {e.get("providerId") for e in ex}
        for prov in ("idp-detect-existing-broker-user", "idp-auto-link"):
            if prov not in have:
                self.req("POST", self.realm_path(f"/authentication/flows/{alias}/executions/execution"),
                         json={"provider": prov})
        ex = self.req("GET", self.realm_path(f"/authentication/flows/{alias}/executions")).json()
        for e in ex:
            if e.get("requirement") != "REQUIRED":
                e["requirement"] = "REQUIRED"
                self.req("PUT", self.realm_path(f"/authentication/flows/{alias}/executions"), json=e)
        return alias

    def ensure_google(self, client_id, client_secret):
        alias = self.ensure_first_login_flow()
        idp = {"alias": "google", "providerId": "google", "enabled": True, "trustEmail": True,
               "firstBrokerLoginFlowAlias": alias,
               "config": {"clientId": client_id, "clientSecret": client_secret,
                          "defaultScope": "openid email profile", "syncMode": "IMPORT", "prompt": "select_account"}}
        r = self.req("GET", self.realm_path("/identity-provider/instances/google"), ok=(200, 404))
        if r.status_code == 200:
            keep = r.json().get("postBrokerLoginFlowAlias")
            if keep:
                idp["postBrokerLoginFlowAlias"] = keep
            self.req("PUT", self.realm_path("/identity-provider/instances/google"), json=idp)
            return "Google IdP diperbarui"
        self.req("POST", self.realm_path("/identity-provider/instances"), json=idp)
        return "Google IdP dibuat"

    def ensure_reauth(self):
        """Paksa login ulang: sesi SSO Keycloak dibuat singkat dan Google selalu menampilkan pilih akun (prompt=select_account; Google tidak mendukung prompt=login)."""
        r = self.req("GET", self.realm_path()).json()
        r["ssoSessionIdleTimeout"], r["ssoSessionMaxLifespan"] = 60, 180
        r["rememberMe"] = False
        self.req("PUT", self.realm_path(), json=r)
        g = self.req("GET", self.realm_path("/identity-provider/instances/google"), ok=(200, 404))
        if g.status_code == 200:
            idp = g.json()
            idp.setdefault("config", {})["prompt"] = "select_account"
            self.req("PUT", self.realm_path("/identity-provider/instances/google"), json=idp)
        return "login ulang dipaksa (sesi SSO 60 dtk, Google pilih akun)"

    # ---- OTP Authenticator tiap login Google ----
    OTP_FLOW = "vpn-otp-each-login"

    def ensure_otp_flow(self):
        """Flow pasca-login berisi satu langkah OTP Form (wajib). User yang belum punya OTP diminta mendaftar."""
        alias = self.OTP_FLOW
        flows = self.req("GET", self.realm_path("/authentication/flows")).json()
        if not any(f["alias"] == alias for f in flows):
            self.req("POST", self.realm_path("/authentication/flows"),
                     json={"alias": alias, "providerId": "basic-flow", "topLevel": True, "builtIn": False,
                           "description": "Kode OTP Authenticator setiap login Google"})
        ex = self.req("GET", self.realm_path(f"/authentication/flows/{alias}/executions")).json()
        if not any(e.get("providerId") == "auth-otp-form" for e in ex):
            self.req("POST", self.realm_path(f"/authentication/flows/{alias}/executions/execution"),
                     json={"provider": "auth-otp-form"})
            ex = self.req("GET", self.realm_path(f"/authentication/flows/{alias}/executions")).json()
        for e in ex:
            if e.get("requirement") != "REQUIRED":
                e["requirement"] = "REQUIRED"
                self.req("PUT", self.realm_path(f"/authentication/flows/{alias}/executions"), json=e)
        ra = self.req("GET", self.realm_path("/authentication/required-actions/CONFIGURE_TOTP"), ok=(200, 404))
        if ra.status_code == 200 and not ra.json().get("enabled"):
            j = ra.json()
            j["enabled"] = True
            self.req("PUT", self.realm_path("/authentication/required-actions/CONFIGURE_TOTP"), json=j)
        return alias

    IDPS = ("google", "azure")

    def idp_get(self, alias):
        r = self.req("GET", self.realm_path(f"/identity-provider/instances/{alias}"), ok=(200, 404))
        return r.json() if r.status_code == 200 else None

    def otp_enabled(self):
        return any((i := self.idp_get(a)) and i.get("postBrokerLoginFlowAlias") == self.OTP_FLOW for a in self.IDPS)

    def set_otp(self, on):
        found = [i for i in (self.idp_get(a) for a in self.IDPS) if i]
        if not found:
            raise RuntimeError("Belum ada login Google atau Microsoft yang aktif")
        flow = self.ensure_otp_flow() if on else ""
        for idp in found:
            idp["postBrokerLoginFlowAlias"] = flow
            self.req("PUT", self.realm_path(f"/identity-provider/instances/{idp['alias']}"), json=idp)
        return on

    def reset_otp(self, user_id):
        """Hapus semua OTP user (HP hilang): login berikutnya diminta daftar ulang. Mengembalikan jumlah yang dihapus."""
        n = 0
        for c in self.req("GET", self.realm_path(f"/users/{user_id}/credentials")).json():
            if c.get("type") == "otp":
                self.req("DELETE", self.realm_path(f"/users/{user_id}/credentials/{c['id']}"))
                n += 1
        return n

    def ensure_auto_redirect(self, provider="google"):
        """Browser flow langsung ke satu IdP (tanpa halaman login Keycloak)."""
        ex = self.req("GET", self.realm_path("/authentication/flows/browser/executions")).json()
        red = next((e for e in ex if e.get("providerId") == "identity-provider-redirector"), None)
        if not red:
            return "redirector tidak ditemukan (dilewati)"
        if red.get("requirement") != "ALTERNATIVE":
            red["requirement"] = "ALTERNATIVE"
            self.req("PUT", self.realm_path("/authentication/flows/browser/executions"), json=red)
        if red.get("authenticationConfig"):
            cfg = self.req("GET", self.realm_path(f"/authentication/config/{red['authenticationConfig']}")).json()
            cfg["config"]["defaultProvider"] = provider
            self.req("PUT", self.realm_path(f"/authentication/config/{cfg['id']}"), json=cfg)
        else:
            self.req("POST", self.realm_path(f"/authentication/executions/{red['id']}/config"),
                     json={"alias": provider + "-redirect", "config": {"defaultProvider": provider}})
        return f"login langsung ke {provider}"

    def disable_auto_redirect(self):
        ex = self.req("GET", self.realm_path("/authentication/flows/browser/executions")).json()
        red = next((e for e in ex if e.get("providerId") == "identity-provider-redirector"), None)
        if red and red.get("requirement") != "DISABLED":
            red["requirement"] = "DISABLED"
            self.req("PUT", self.realm_path("/authentication/flows/browser/executions"), json=red)

    def login_methods(self):
        """(daftar IdP aktif, ada LDAP?)"""
        idps = self.req("GET", self.realm_path("/identity-provider/instances")).json()
        on = [i["alias"] for i in idps if i.get("enabled", True) and i["alias"] in self.IDPS]
        return on, self.ldap_component() is not None

    def sync_login_mode(self):
        """Satu IdP saja dan tanpa LDAP: langsung ke IdP itu. Selain itu: tampilkan halaman login Keycloak
        (tombol Google/Microsoft dan form username-password LDAP)."""
        idps, ldap = self.login_methods()
        if len(idps) == 1 and not ldap:
            self.ensure_auto_redirect(idps[0])
            return f"login langsung ke {idps[0]}"
        self.disable_auto_redirect()
        return "halaman login Keycloak (pilihan metode)" if (idps or ldap) else "belum ada metode login"

    # ---- Microsoft Entra ID (Azure AD) lewat OIDC ----
    def ensure_azure(self, tenant, client_id, client_secret):
        alias = self.ensure_first_login_flow()
        b = f"https://login.microsoftonline.com/{tenant}"
        cfg = {"clientId": client_id, "clientSecret": client_secret,
               "authorizationUrl": b + "/oauth2/v2.0/authorize", "tokenUrl": b + "/oauth2/v2.0/token",
               "jwksUrl": b + "/discovery/v2.0/keys", "issuer": b + "/v2.0",
               "userInfoUrl": "https://graph.microsoft.com/oidc/userinfo", "logoutUrl": b + "/oauth2/v2.0/logout",
               "useJwksUrl": "true", "validateSignature": "true", "clientAuthMethod": "client_secret_post",
               "defaultScope": "openid email profile", "syncMode": "IMPORT", "prompt": "select_account"}
        idp = {"alias": "azure", "displayName": "Microsoft", "providerId": "oidc", "enabled": True, "trustEmail": True,
               "firstBrokerLoginFlowAlias": alias, "config": cfg}
        cur = self.idp_get("azure")
        if cur:
            if cur.get("postBrokerLoginFlowAlias"):
                idp["postBrokerLoginFlowAlias"] = cur["postBrokerLoginFlowAlias"]
            self.req("PUT", self.realm_path("/identity-provider/instances/azure"), json=idp)
            return "Microsoft IdP diperbarui"
        self.req("POST", self.realm_path("/identity-provider/instances"), json=idp)
        return "Microsoft IdP dibuat"

    def delete_idp(self, alias):
        r = self.req("DELETE", self.realm_path(f"/identity-provider/instances/{alias}"), ok=(200, 204, 404))
        return r.status_code != 404

    # ---- LDAP / Active Directory (User Federation) ----
    LDAP_TYPE = "org.keycloak.storage.UserStorageProvider"

    def ldap_component(self):
        rid = self.req("GET", self.realm_path()).json()["id"]
        for c in self.req("GET", self.realm_path("/components"),
                          params={"type": self.LDAP_TYPE, "parent": rid}).json():
            if c.get("providerId") == "ldap":
                return c
        return None

    @staticmethod
    def ldap_config(c, bind_pw):
        ad = c.get("type") == "ad"
        cfg = {"enabled": ["true"], "priority": ["0"], "vendor": ["ad" if ad else "other"],
               "connectionUrl": [c["url"]], "usersDn": [c["users_dn"]], "authType": ["simple"],
               "bindDn": [c["bind_dn"]], "bindCredential": [bind_pw],
               "usernameLDAPAttribute": ["sAMAccountName" if ad else "uid"],
               "rdnLDAPAttribute": ["cn" if ad else "uid"],
               "uuidLDAPAttribute": ["objectGUID" if ad else "entryUUID"],
               "userObjectClasses": ["person, organizationalPerson, user" if ad else "inetOrgPerson, organizationalPerson"],
               "editMode": ["UNSYNCED"], "importEnabled": ["true"], "syncRegistrations": ["false"],
               "searchScope": ["2"], "pagination": ["true"], "connectionPooling": ["true"],
               "cachePolicy": ["DEFAULT"], "fullSyncPeriod": ["-1"], "changedSyncPeriod": ["-1"],
               "batchSizeForSync": ["1000"], "validatePasswordPolicy": ["false"], "trustEmail": ["true"],
               "startTls": ["false"], "useTruststoreSpi": ["ldapsOnly"]}
        if c.get("filter"):
            cfg["customUserSearchFilter"] = [c["filter"]]
        return cfg

    def test_ldap(self, url, bind_dn, bind_pw):
        base = {"connectionUrl": url, "bindDn": bind_dn, "bindCredential": bind_pw,
                "useTruststoreSpi": "ldapsOnly", "authType": "simple", "connectionTimeout": "", "startTls": "false"}
        self.req("POST", self.realm_path("/testLDAPConnection"), json={**base, "action": "testConnection"})
        self.req("POST", self.realm_path("/testLDAPConnection"), json={**base, "action": "testAuthentication"})
        return "koneksi dan bind berhasil"

    def ensure_ldap(self, c, bind_pw):
        rid = self.req("GET", self.realm_path()).json()["id"]
        body = {"name": "ldap", "providerId": "ldap", "providerType": self.LDAP_TYPE, "parentId": rid,
                "config": self.ldap_config(c, bind_pw)}
        cur = self.ldap_component()
        if cur:
            body["id"] = cur["id"]
            self.req("PUT", self.realm_path(f"/components/{cur['id']}"), json=body)
            return "LDAP diperbarui"
        self.req("POST", self.realm_path("/components"), json=body)
        return "LDAP dibuat"

    def sync_ldap(self):
        cur = self.ldap_component()
        if not cur:
            raise RuntimeError("LDAP belum diatur")
        r = self.req("POST", self.realm_path(f"/user-storage/{cur['id']}/sync"),
                     params={"action": "triggerFullSync"}).json()
        return r.get("status") or "sinkron selesai"

    def delete_ldap(self):
        cur = self.ldap_component()
        if cur:
            self.req("DELETE", self.realm_path(f"/components/{cur['id']}"))
        return bool(cur)

    def ensure_saml_client(self, vpn_host, port):
        eid = f"https://{vpn_host}:{port}/saml/sp/metadata/AC-SAML"
        acs = f"https://{vpn_host}:{port}/+CSCOE+/saml/sp/acs"
        body = {"clientId": eid, "protocol": "saml", "enabled": True, "name": "ocserv VPN",
                "redirectUris": [acs], "baseUrl": acs, "frontchannelLogout": False,
                "fullScopeAllowed": False,
                "attributes": {"saml.assertion.signature": "true", "saml.server.signature": "true",
                               "saml.client.signature": "false", "saml.force.post.binding": "true",
                               "saml_name_id_format": "email", "saml.authnstatement": "true",
                               "saml_assertion_consumer_url_post": acs,
                               "saml.signature.algorithm": "RSA_SHA256"}}
        cur = self.req("GET", self.realm_path("/clients"), params={"clientId": eid}).json()
        if cur:
            body["id"] = cur[0]["id"]
            self.req("PUT", self.realm_path(f"/clients/{cur[0]['id']}"), json=body)
            return "klien SAML diperbarui"
        self.req("POST", self.realm_path("/clients"), json=body)
        return "klien SAML dibuat"

    def delete_saml_client(self, vpn_host, port):
        eid = f"https://{vpn_host}:{port}/saml/sp/metadata/AC-SAML"
        cur = self.req("GET", self.realm_path("/clients"), params={"clientId": eid}).json()
        for c in cur:
            self.req("DELETE", self.realm_path(f"/clients/{c['id']}"))
        return bool(cur)

    def ensure_api_client(self, cid="vpn-admin-api"):
        cur = self.req("GET", self.realm_path("/clients"), params={"clientId": cid}).json()
        if not cur:
            self.req("POST", self.realm_path("/clients"),
                     json={"clientId": cid, "publicClient": False, "serviceAccountsEnabled": True,
                           "standardFlowEnabled": False, "directAccessGrantsEnabled": False})
            cur = self.req("GET", self.realm_path("/clients"), params={"clientId": cid}).json()
        uid = cur[0]["id"]
        su = self.req("GET", self.realm_path(f"/clients/{uid}/service-account-user")).json()["id"]
        rm = self.req("GET", self.realm_path("/clients"), params={"clientId": "realm-management"}).json()[0]["id"]
        roles = [x for x in self.req("GET", self.realm_path(f"/clients/{rm}/roles")).json()
                 if x["name"] in ("manage-users", "view-users")]
        self.req("POST", self.realm_path(f"/users/{su}/role-mappings/clients/{rm}"), json=roles)
        secret = self.req("GET", self.realm_path(f"/clients/{uid}/client-secret")).json()["value"]
        return cid, secret

    def ensure_user(self, email):
        email = email.strip().lower()
        if self.req("GET", self.realm_path("/users"), params={"email": email, "exact": "true"}).json():
            return False
        self.req("POST", self.realm_path("/users"), json=user_body(email))
        return True

    def fetch_idp(self, public_host):
        """Descriptor SAML dengan URL publik (lewat header X-Forwarded-*)."""
        r = requests.get(f"{self.base}/realms/{self.realm}/protocol/saml/descriptor", timeout=T,
                         headers={"X-Forwarded-Host": public_host, "X-Forwarded-Proto": "https",
                                  "X-Forwarded-Port": "443"})
        r.raise_for_status()
        xml = r.text
        root = ET.fromstring(xml)
        ns = {"md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#"}
        kd = root.find(".//md:IDPSSODescriptor/md:KeyDescriptor[@use='signing']", ns)
        if kd is None:
            kd = root.find(".//md:IDPSSODescriptor/md:KeyDescriptor", ns)
        b64 = re.sub(r"\s+", "", kd.find(".//ds:X509Certificate", ns).text)
        pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) \
              + "\n-----END CERTIFICATE-----\n"
        if f"https://{public_host}/" not in xml:
            raise RuntimeError("Metadata IdP tidak memuat domain SSO. Cek proxy host NPM di domain SSO "
                               "(harus meneruskan header Host/X-Forwarded-*).")
        return xml, pem


def user_body(email, name=""):
    local = email.split("@")[0]
    return {"username": email, "email": email, "enabled": True, "emailVerified": True,
            "firstName": (name or local)[:60] or "user", "lastName": "VPN"}
