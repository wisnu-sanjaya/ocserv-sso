#!/usr/bin/env python3
"""Patch sec-mod-db.c: putus oleh admin/server = cookie langsung batal (wajib login ulang),
putus dari sisi klien atau koneksi drop = cookie tetap berlaku selama cookie-timeout (auto-login ulang).
Build gagal bila potongan kode tidak ditemukan, supaya perubahan upstream tidak lolos diam-diam."""
import sys
p = sys.argv[1]
s = open(p).read()
a = """		if (e->vhost->perm_config.config->persistent_cookies == 0
		    && (e->discon_reason == REASON_SERVER_DISCONNECT
			|| e->discon_reason == REASON_SESSION_TIMEOUT
			|| (e->session_is_open
			    && e->discon_reason == REASON_USER_DISCONNECT))) {"""
a2 = """		if (e->discon_reason == REASON_SERVER_DISCONNECT
		    || e->discon_reason == REASON_SESSION_TIMEOUT
		    || (e->vhost->perm_config.config->persistent_cookies == 0
			&& e->session_is_open
			&& e->discon_reason == REASON_USER_DISCONNECT)) {"""
b = """				if (!e->vhost->perm_config.config->
				    persistent_cookies
				    || (now + AUTH_SLACK_TIME >= e->exptime))
					e->exptime = now + AUTH_SLACK_TIME;"""
b2 = """				if (!e->vhost->perm_config.config->
				    persistent_cookies)
					e->exptime = now + AUTH_SLACK_TIME;
				else
					e->exptime = now +
					    e->vhost->perm_config.config->
					    cookie_timeout + AUTH_SLACK_TIME;"""
for x in (a, b):
    if s.count(x) != 1:
        sys.exit("patch-cookie: potongan kode tidak ditemukan di " + p)
open(p, "w").write(s.replace(a, a2).replace(b, b2))
print("patch-cookie: ok")
