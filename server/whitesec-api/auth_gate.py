"""Dang nhap moi duoc XEM dashboard (v2.26, 25/11/2026).

nginx goi GET /api/auth/check (auth_request) truoc MOI request /api/* - ca backend :8000 lan dich vu chi doc :8001:
  - WHITESEC_DASHBOARD_LOGIN != on        -> 204 (mo nhu cu, khong chan gi)
  - /api/auth/*, /api/health, /api/ci/*   -> 204 (dang nhap, kiem tra song, GitLab Runner co token rieng)
  - chua dang nhap / phien het han         -> 401
  - thao tac quan tri (xoa du an, duyet Gate) ma tai khoan khong nam trong WHITESEC_ADMINS -> 403
  - con lai                                -> 204
GET /api/auth/session -> {login_required, user: {username, admin}} cho dashboard (nut xoa / duyet chi hien voi admin).
Moi tai khoan dang nhap xem CHUNG du lieu cua nhom; khong tach theo nguoi gui.
"""
import os
import re

from fastapi import APIRouter, Cookie, Header, HTTPException, Response

import scan_requests as sr

router = APIRouter()
PUBLIC = re.compile(r"^/api/(auth/|health$|health\?|ci/)")
# Thao tac quan tri: (METHOD, duong dan). Doi bang WHITESEC_ADMIN_ACTIONS (regex tren "METHOD /duong/dan").
ADMIN_ACTIONS = re.compile(os.environ.get(
    "WHITESEC_ADMIN_ACTIONS",
    r"^(DELETE /api/projects/\d+|POST /api/reviews|POST /api/versions/\d+/approve|POST /api/demo-runs/[^/]+/approve)(\?|$)"))


def admins() -> set[str]:
    return {x.strip().lower() for x in os.environ.get("WHITESEC_ADMINS", "").split(",") if x.strip()}


def _user(ws_session):
    try:
        return sr.current_user(ws_session)
    except HTTPException:
        return None


def _is_admin(username: str) -> bool:
    a = admins()
    return not a or username.lower() in a          # chua khai bao admin nao -> moi tai khoan deu la admin


@router.get("/api/auth/check", include_in_schema=False)
def check(ws_session: str | None = Cookie(default=None),
          x_original_uri: str | None = Header(default=None), x_original_method: str | None = Header(default=None)):
    uri, method = (x_original_uri or ""), (x_original_method or "GET").upper()
    if not sr.LOGIN_REQUIRED or PUBLIC.match(uri):
        return Response(status_code=204)
    u = _user_cached(ws_session)
    if u is None:
        return Response(status_code=401)
    if ADMIN_ACTIONS.match(f"{method} {uri}") and not _is_admin(u["username"]):
        return Response(status_code=403)
    return Response(status_code=204)


@router.get("/api/auth/session")
def session(ws_session: str | None = Cookie(default=None)):
    if not sr.LOGIN_REQUIRED:
        return {"login_required": False, "user": None}
    u = _user(ws_session)
    return {"login_required": True, "user": u and {"username": u["username"], "admin": _is_admin(u["username"])}}


# 25/11/2026: nho phien HOP LE 30s cho /api/auth/check (nginx goi o MOI request /api/*).
#   Truoc do moi request mo 1 ket noi CSDL -> "too many connections for role whitesec_status" -> 500.
#   Khong nho ket qua None/loi. /api/auth/session van hoi CSDL (dang xuat co hieu luc ngay tren dashboard).
import time as _time
_SESS = {}
def _user_cached(ws_session):
    if not ws_session:
        return _user(ws_session)
    now = _time.monotonic(); hit = _SESS.get(ws_session)
    if hit and now - hit[0] < 30:
        return hit[1]
    u = _user(ws_session)
    if u:
        if len(_SESS) > 2000: _SESS.clear()
        _SESS[ws_session] = (now, u)
    else:
        _SESS.pop(ws_session, None)
    return u
