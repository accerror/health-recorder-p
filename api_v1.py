"""
health-recorder 的 App 专用 API（v1）
=====================================
给独立 Android 客户端用。和网页版共用同一个数据库，互不影响。

挂载方式（在 app.py 末尾）：
    from api_v1 import init_api
    init_api(app, db, User, HealthRecord, BG_TYPE_MAP)

认证：每台设备一个令牌，写在请求头里，二选一
    Authorization: Bearer <token>
    X-Api-Key: <token>

令牌生成：python mint_token.py <用户名> [设备名]
"""

import base64
import hashlib
import hmac
import json as _json
import os
import secrets
import threading
import time
import urllib.request as _urlreq
from datetime import datetime, timedelta
from functools import wraps

from flask import Blueprint, jsonify, request
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String

TOKEN_PREFIX = "hr_"


def _feishu_conf():
    """飞书群机器人配置，只从环境变量读：FEISHU_WEBHOOK（必填）+ FEISHU_SECRET（加签时填）。"""
    return (os.environ.get("FEISHU_WEBHOOK", "").strip(),
            os.environ.get("FEISHU_SECRET", "").strip())


def _feishu_sign(secret, timestamp):
    """飞书加签：key = f"{timestamp}\n{secret}"，对空串做 HMAC-SHA256，再 base64。"""
    string_to_sign = "{}\n{}".format(timestamp, secret)
    code = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
    return base64.b64encode(code).decode("utf-8")


def _feishu_notify(text):
    """把消息推给管理员。没配地址就静默跳过，绝不挡住写库和返回。"""
    hook, secret = _feishu_conf()
    if not hook:
        return
    try:
        payload = {"msg_type": "text", "content": {"text": text}}
        if secret:
            ts = int(time.time())
            payload["timestamp"] = ts
            payload["sign"] = _feishu_sign(secret, ts)
        data = _json.dumps(payload).encode("utf-8")
        req = _urlreq.Request(hook, data=data,
                              headers={"Content-Type": "application/json"})
        _urlreq.urlopen(req, timeout=5).read()
    except Exception:
        pass


def _parse_dt(value):
    """宽松解析客户端时间：2026-12-07T08:30 / 2026-12-07 08:30 / 2026-12-07 08:30:15 / 空=现在"""
    if not value:
        return datetime.now()
    if isinstance(value, datetime):
        return value
    text = str(value).strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError("时间格式看不懂：%s" % value)


def _to_int(value, name, low, high):
    if value in (None, ""):
        raise ValueError("%s 不能为空" % name)
    try:
        num = int(value)
    except (TypeError, ValueError):
        raise ValueError("%s 必须是整数" % name)
    if not low <= num <= high:
        raise ValueError("%s 超出合理范围（%d~%d）" % (name, low, high))
    return num


def init_api(app, db, User, HealthRecord, BG_TYPE_MAP, Medicine=None, ReportMessage=None):
    """注册 API。模型在函数内定义，挂在调用方的 db 上。"""

    class ApiToken(db.Model):
        __tablename__ = "api_token"
        id = db.Column(Integer, primary_key=True)
        token = db.Column(String(64), unique=True, nullable=False, index=True)
        user_id = db.Column(Integer, ForeignKey("user.id"), nullable=False, index=True)
        device = db.Column(String(80), nullable=True)
        created_at = db.Column(DateTime, default=datetime.now)
        last_used_at = db.Column(DateTime, nullable=True)
        revoked = db.Column(Boolean, default=False, nullable=False)

    with app.app_context():
        db.create_all()

    bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

    def _record_dict(r, with_user=False):
        data = {
            "id": r.id,
            "type": r.record_type,
            "date": r.date.strftime("%Y-%m-%d %H:%M") if r.date else None,
            "systolic": r.systolic,
            "diastolic": r.diastolic,
            "pulse": r.pulse,
            "glucose": r.glucose,
            "bg_type": r.bg_type,
            "bg_type_label": BG_TYPE_MAP.get(r.bg_type, r.bg_type),
            "notes": r.notes or "",
        }
        if with_user:
            owner = db.session.get(User, r.user_id)
            if owner is not None:
                data["user"] = owner.real_name or owner.username
                data["user_id"] = owner.id
        return data

    def _current_token():
        header = request.headers.get("Authorization", "")
        if header.lower().startswith("bearer "):
            return header[7:].strip()
        return (request.headers.get("X-Api-Key") or "").strip()

    def require_token(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = _current_token()
            if not token:
                return jsonify(ok=False, error="缺少令牌"), 401
            row = ApiToken.query.filter_by(token=token, revoked=False).first()
            if row is None:
                return jsonify(ok=False, error="令牌无效"), 401
            user = db.session.get(User, row.user_id)
            if user is None:
                return jsonify(ok=False, error="用户不存在"), 401
            row.last_used_at = datetime.now()
            db.session.commit()
            request.api_user = user
            request.api_token = row
            return fn(*args, **kwargs)

        return wrapper

    def _scope():
        """返回 (是否管理员, 过滤用的 user_id 或 None)"""
        user = request.api_user
        if getattr(user, "is_admin", False):
            want = request.args.get("user_id", type=int)
            return True, want
        return False, user.id

    def _is_admin():
        return bool(getattr(request.api_user, "is_admin", False))

    def _own_record(record_id):
        """只允许操作自己账号下的记录"""
        return HealthRecord.query.filter_by(id=record_id, user_id=request.api_user.id).first()

    # ---------------- 无需令牌：探活 ----------------
    @bp.get("/ping")
    def ping():
        return jsonify(ok=True, service="health-recorder-api", version=1)

    # ---------------- 药品库 ----------------
    def _medicine_dict(m):
        return {
            "id": m.id,
            "name": m.name,
            "spec": m.spec or "",
            "dosage_form": m.dosage_form or "",
            "manufacturer": m.manufacturer or "",
            "approval": m.approval or "",
        }

    @bp.get("/medicines")
    @require_token
    def medicines():
        if Medicine is None:
            return jsonify(ok=True, medicines=[])
        rows = Medicine.query.order_by(Medicine.name).all()
        return jsonify(ok=True, medicines=[_medicine_dict(m) for m in rows])

    @bp.post("/medicines")
    @require_token
    def create_medicine():
        if Medicine is None:
            return jsonify(ok=False, error="服务端没启用药品库"), 501
        if not _is_admin():
            return jsonify(ok=False, error="只有管理员能加药品"), 403
        data = request.get_json(silent=True) or request.form
        name = (data.get("name") or "").strip()[:100]
        if not name:
            return jsonify(ok=False, error="药名不能空"), 400
        if Medicine.query.filter_by(name=name).first():
            return jsonify(ok=False, error="药品已存在：" + name), 400
        def _f(key, n):
            return ((data.get(key) or "").strip()[:n]) or None
        med = Medicine(
            name=name,
            spec=_f("spec", 100),
            dosage_form=_f("dosage_form", 60),
            manufacturer=_f("manufacturer", 200),
            approval=_f("approval", 100),
        )
        db.session.add(med)
        db.session.commit()
        return jsonify(ok=True, id=med.id, medicine=_medicine_dict(med)), 201

    @bp.get("/users")
    @require_token
    def users():
        if not _is_admin():
            return jsonify(ok=False, error="只有管理员能看"), 403
        rows = User.query.order_by(User.id).all()
        return jsonify(ok=True, users=[
            {"id": u.id, "username": u.username, "real_name": u.real_name or u.username,
             "is_admin": bool(u.is_admin)} for u in rows])

    # ---------------- 买药申请（写给管理员，网页上"用药申请"同一张表）----------------
    @bp.get("/reports")
    @require_token
    def my_reports():
        if ReportMessage is None:
            return jsonify(ok=True, reports=[])
        query = ReportMessage.query
        if not _is_admin():
            query = query.filter(ReportMessage.user_id == request.api_user.id)
        rows = query.order_by(ReportMessage.created_at.desc()).limit(30).all()
        return jsonify(
            ok=True,
            reports=[
                {
                    "id": r.id,
                    "subject": r.subject or "",
                    "content": r.content or "",
                    "created_at": r.created_at.strftime("%Y-%m-%d %H:%M") if r.created_at else None,
                    "is_read": bool(r.is_read),
                    "from_user": (db.session.get(User, r.user_id).real_name
                                  if db.session.get(User, r.user_id) else ""),
                }
                for r in rows
            ],
        )

    @bp.post("/reports")
    @require_token
    def create_report():
        if ReportMessage is None:
            return jsonify(ok=False, error="服务端没启用申请功能"), 501
        data = request.get_json(silent=True) or request.form
        content = (data.get("content") or "").strip()[:1000]
        if not content:
            return jsonify(ok=False, error="写点内容：要买什么药、要多少"), 400
        subject = (data.get("subject") or "买药申请").strip()[:200]
        admin = User.query.filter_by(is_admin=True).order_by(User.id).first()
        if admin is None:
            return jsonify(ok=False, error="服务器上还没有管理员账号"), 500
        msg = ReportMessage(
            user_id=request.api_user.id,
            admin_id=admin.id,
            content=content,
            subject=subject,
        )
        db.session.add(msg)
        db.session.commit()

        # 通知管理员：飞书群机器人（没配就跳过），别阻塞响应
        try:
            who = request.api_user.real_name or request.api_user.username
            body = content if len(content) <= 700 else content[:700] + "…"
            _text = "📋 新的买药申请\n{}：{}\n{}".format(who, subject, body)
            threading.Thread(target=_feishu_notify, args=(_text,), daemon=True).start()
        except Exception:
            pass

        return jsonify(ok=True, id=msg.id), 201

    # ---------------- 当前账号 ----------------
    @bp.get("/me")
    @require_token
    def me():
        token = request.api_token
        return jsonify(
            ok=True,
            user={
                "username": request.api_user.username,
                "real_name": request.api_user.real_name or request.api_user.username,
                "is_admin": bool(getattr(request.api_user, "is_admin", False)),
            },
            device=token.device,
        )

    # ---------------- 写记录 ----------------
    @bp.post("/records")
    @require_token
    def create_record():
        data = request.get_json(silent=True) or request.form
        kind = (data.get("type") or "").strip()
        try:
            when = _parse_dt(data.get("date"))
            notes = (data.get("notes") or "").strip()[:200]
            if kind == "bp":
                record = HealthRecord(
                    date=when,
                    systolic=_to_int(data.get("systolic"), "收缩压", 40, 300),
                    diastolic=_to_int(data.get("diastolic"), "舒张压", 20, 200),
                    pulse=_to_int(data.get("pulse"), "脉率", 20, 250) if data.get("pulse") not in (None, "") else None,
                    notes=notes,
                    user_id=request.api_user.id,
                    record_type="bp",
                )
            elif kind == "bg":
                raw = data.get("glucose")
                try:
                    glucose = round(float(raw), 1)
                except (TypeError, ValueError):
                    raise ValueError("血糖值必须是数字")
                if not 1.0 <= glucose <= 40.0:
                    raise ValueError("血糖值超出合理范围（1.0~40.0）")
                bg_type = (data.get("bg_type") or "random").strip()
                if bg_type not in BG_TYPE_MAP:
                    bg_type = "random"
                record = HealthRecord(
                    date=when,
                    glucose=glucose,
                    bg_type=bg_type,
                    notes=notes,
                    user_id=request.api_user.id,
                    record_type="bg",
                )
            else:
                return jsonify(ok=False, error="type 只能是 bp 或 bg"), 400
            db.session.add(record)
            db.session.commit()
            return jsonify(ok=True, record=_record_dict(record)), 201
        except ValueError as e:
            return jsonify(ok=False, error=str(e)), 400

    # ---------------- 读记录 ----------------
    @bp.get("/records")
    @require_token
    def list_records():
        days = request.args.get("days", type=int) or 7
        days = max(1, min(days, 365))
        kind = (request.args.get("type") or "").strip()
        limit = min(request.args.get("limit", type=int) or 200, 500)
        since = datetime.now() - timedelta(days=days)
        admin, scope_user = _scope()
        query = HealthRecord.query.filter(HealthRecord.date >= since)
        if scope_user is not None:
            query = query.filter(HealthRecord.user_id == scope_user)
        if kind in ("bp", "bg"):
            query = query.filter(HealthRecord.record_type == kind)
        rows = query.order_by(HealthRecord.date.desc()).limit(limit).all()
        return jsonify(ok=True, days=days, count=len(rows),
                       scope="all" if (admin and scope_user is None) else "self",
                       records=[_record_dict(r, with_user=admin) for r in rows])

    # ---------------- 首页摘要 ----------------
    @bp.get("/summary")
    @require_token
    def summary():
        now = datetime.now()
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        week_start = today_start - timedelta(days=6)
        admin, scope_user = _scope()

        today_q = HealthRecord.query.filter(HealthRecord.date >= today_start)
        week_q = HealthRecord.query.filter(HealthRecord.date >= week_start)
        if scope_user is not None:
            today_q = today_q.filter(HealthRecord.user_id == scope_user)
            week_q = week_q.filter(HealthRecord.user_id == scope_user)
        today_rows = today_q.order_by(HealthRecord.date.desc()).all()
        week_rows = week_q.all()
        last = today_rows[0] if today_rows else None

        glucoses = [r.glucose for r in week_rows if r.record_type == "bg" and r.glucose]
        high = [g for g in glucoses if g >= 7.8]
        low = [g for g in glucoses if g <= 3.9]

        by_day = {}
        for offset in range(7):
            key = (today_start - timedelta(days=offset)).strftime("%Y-%m-%d")
            by_day[key] = 0
        for r in week_rows:
            key = r.date.strftime("%Y-%m-%d")
            if key in by_day:
                by_day[key] += 1

        return jsonify(
            ok=True,
            scope="all" if (admin and scope_user is None) else "self",
            today={"count": len(today_rows), "target": 3,
                   "last": _record_dict(last, with_user=admin) if last else None},
            week={
                "count": len(week_rows),
                "avg_glucose": round(sum(glucoses) / len(glucoses), 1) if glucoses else None,
                "high_count": len(high),
                "low_count": len(low),
                "by_day": [{"date": d, "count": c} for d, c in sorted(by_day.items())],
            },
            server_time=now.strftime("%Y-%m-%d %H:%M"),
        )

    # ---------------- 改 ----------------
    @bp.patch("/records/<int:record_id>")
    @require_token
    def update_record(record_id):
        record = _own_record(record_id)
        if record is None:
            return jsonify(ok=False, error="记录不存在"), 404
        data = request.get_json(silent=True) or request.form
        try:
            if data.get("date"):
                record.date = _parse_dt(data.get("date"))
            if "notes" in data:
                record.notes = (data.get("notes") or "").strip()[:200]
            if record.record_type == "bp":
                if data.get("systolic") not in (None, ""):
                    record.systolic = _to_int(data.get("systolic"), "收缩压", 40, 300)
                if data.get("diastolic") not in (None, ""):
                    record.diastolic = _to_int(data.get("diastolic"), "舒张压", 20, 200)
                if "pulse" in data:
                    record.pulse = (
                        _to_int(data.get("pulse"), "脉率", 20, 250) if data.get("pulse") not in (None, "") else None
                    )
            else:
                if data.get("glucose") not in (None, ""):
                    glucose = round(float(data.get("glucose")), 1)
                    if not 1.0 <= glucose <= 40.0:
                        raise ValueError("血糖值超出合理范围（1.0~40.0）")
                    record.glucose = glucose
                if data.get("bg_type") in BG_TYPE_MAP:
                    record.bg_type = data.get("bg_type")
            db.session.commit()
            return jsonify(ok=True, record=_record_dict(record))
        except ValueError as e:
            return jsonify(ok=False, error=str(e)), 400

    # ---------------- 删 ----------------
    @bp.delete("/records/<int:record_id>")
    @require_token
    def delete_record(record_id):
        record = _own_record(record_id)
        if record is None:
            return jsonify(ok=False, error="记录不存在"), 404
        db.session.delete(record)
        db.session.commit()
        return jsonify(ok=True, deleted=record_id)

    app.register_blueprint(bp)

    def mint_token(user, device="android"):
        """生成并保存一个新令牌（调用方负责 commit）"""
        token = TOKEN_PREFIX + secrets.token_hex(24)
        row = ApiToken(token=token, user_id=user.id, device=device)
        db.session.add(row)
        db.session.commit()
        return token

    app.extensions["hr_api"] = {
        "model": ApiToken,
        "mint": mint_token,
        "revoke": lambda token: ApiToken.query.filter_by(token=token).update({"revoked": True}),
    }
    return bp
