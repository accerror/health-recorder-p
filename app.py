import csv
import io
import os
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, render_template_string, request, redirect, url_for, flash, Response, abort, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import Integer, String, Float, DateTime, Boolean, ForeignKey, text
from werkzeug.security import generate_password_hash, check_password_hash

# ---------- 常量定义 ----------
BG_TYPE_MAP = {
    'fasting': '空腹',
    'postprandial': '饭后',
    'random': '随机'
}
CSV_COLUMNS = ['类型', '日期', '收缩压', '舒张压', '脉率', '血糖类型', '血糖值', '备注']
CSV_COLUMNS_ADMIN = ['用户名', '类型', '日期', '收缩压', '舒张压', '脉率', '血糖类型', '血糖值', '备注']

# ---------- 配置 ----------
def _load_secret_key():
    """优先用环境变量；没设就在实例目录里生成一份并持久化，重启后登录态不失效。"""
    env_key = os.environ.get('SECRET_KEY')
    if env_key:
        return env_key

    instance_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance')
    os.makedirs(instance_dir, exist_ok=True)
    key_file = os.path.join(instance_dir, 'secret_key')
    try:
        with open(key_file, 'r') as f:
            key = f.read().strip()
        if key:
            return key
    except FileNotFoundError:
        pass

    key = secrets.token_hex(32)
    with open(key_file, 'w') as f:
        f.write(key)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key


class Config:
    SECRET_KEY = _load_secret_key()
    SQLALCHEMY_DATABASE_URI = 'sqlite:///health.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

class Base(DeclarativeBase):
    pass

db = SQLAlchemy(model_class=Base)
app = Flask(__name__)
app.config.from_object(Config)
db.init_app(app)

# Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = '请先登录'

# ----------------------------- 辅助函数 -----------------------------
def parse_datetime(date_str: str) -> datetime:
    """将表单中的 datetime-local 字符串转为 datetime 对象"""
    if date_str:
        return datetime.strptime(date_str, '%Y-%m-%dT%H:%M')
    return datetime.now()

def parse_date(date_str: str):
    """将 YYYY-MM-DD 字符串转为日期（当天开始）"""
    if date_str:
        return datetime.strptime(date_str, '%Y-%m-%d')
    return None

def parse_date_end(date_str: str):
    """将 YYYY-MM-DD 字符串转为日期（当天结束）"""
    if date_str:
        return datetime.strptime(date_str, '%Y-%m-%d').replace(hour=23, minute=59, second=59)
    return None

def write_record_to_csv(writer, record):
    """将单条记录写入 CSV writer"""
    if record.record_type == 'bp':
        writer.writerow([
            '血压', record.date.strftime('%Y-%m-%d %H:%M'),
            record.systolic or '', record.diastolic or '', record.pulse or '',
            '', '', record.notes or ''
        ])
    else:
        bg_type_cn = BG_TYPE_MAP.get(record.bg_type, record.bg_type)
        writer.writerow([
            '血糖', record.date.strftime('%Y-%m-%d %H:%M'),
            '', '', '',
            bg_type_cn, record.glucose or '', record.notes or ''
        ])

def apply_date_filters(query, start_date_str, end_date_str):
    """对查询应用日期过滤"""
    start = parse_date(start_date_str)
    if start:
        query = query.filter(HealthRecord.date >= start)
    end = parse_date_end(end_date_str)
    if end:
        query = query.filter(HealthRecord.date <= end)
    return query

def admin_required(f):
    """管理员权限装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

# ----------------------------- 数据模型 -----------------------------
class User(UserMixin, db.Model):
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(200), nullable=False)
    real_name: Mapped[str] = mapped_column(String(80), nullable=True)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    records = db.relationship('HealthRecord', backref='user', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Medicine(db.Model):
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    spec: Mapped[str] = mapped_column(String(100), nullable=True)           # 规格，如 每粒装0.35g
    dosage_form: Mapped[str] = mapped_column(String(60), nullable=True)     # 剂型，如 胶囊剂
    manufacturer: Mapped[str] = mapped_column(String(200), nullable=True)   # 生产单位
    approval: Mapped[str] = mapped_column(String(100), nullable=True)       # 批准文号

class HealthRecord(db.Model):
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    date: Mapped[datetime] = mapped_column(DateTime, default=datetime.now)
    systolic: Mapped[int] = mapped_column(Integer, nullable=True)
    diastolic: Mapped[int] = mapped_column(Integer, nullable=True)
    pulse: Mapped[int] = mapped_column(Integer, nullable=True)
    glucose: Mapped[float] = mapped_column(Float, nullable=True)
    bg_type: Mapped[str] = mapped_column(String(20), nullable=True)
    record_type: Mapped[str] = mapped_column(String(2), nullable=False)
    notes: Mapped[str] = mapped_column(String(200), nullable=True)
    user_id: Mapped[int] = mapped_column(ForeignKey('user.id'), nullable=False)

class ReportMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, ForeignKey('user.id'), nullable=False)
    admin_id = db.Column(db.Integer, ForeignKey('user.id'), nullable=False)
    content = db.Column(db.Text, nullable=False)
    subject = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    is_read = db.Column(db.Boolean, default=False)

    user = db.relationship('User', foreign_keys=[user_id])
    admin = db.relationship('User', foreign_keys=[admin_id])

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# ----------------------------- 创建表及默认数据 -----------------------------
def _ensure_medicine_columns():
    """老库上的 medicine 表补上后加的四个可选列（spec/dosage_form/manufacturer/approval）。"""
    cols = {row[1] for row in db.session.execute(text("PRAGMA table_info(medicine)"))}
    for name, ddl in (
        ("spec", "ALTER TABLE medicine ADD COLUMN spec VARCHAR(100)"),
        ("dosage_form", "ALTER TABLE medicine ADD COLUMN dosage_form VARCHAR(60)"),
        ("manufacturer", "ALTER TABLE medicine ADD COLUMN manufacturer VARCHAR(200)"),
        ("approval", "ALTER TABLE medicine ADD COLUMN approval VARCHAR(100)"),
    ):
        if name not in cols:
            db.session.execute(text(ddl))
    db.session.commit()
    # 以前 name 带 UNIQUE：同名不同规格的药要能各存一条，所以去掉这个约束
    row = db.session.execute(text(
        "select sql from sqlite_master where type='table' and name='medicine'")).fetchone()
    if row and row[0] and 'UNIQUE' in row[0].upper():
        db.session.execute(text("ALTER TABLE medicine RENAME TO medicine_old"))
        db.session.execute(text("""CREATE TABLE medicine (
            id INTEGER NOT NULL PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            spec VARCHAR(100),
            dosage_form VARCHAR(60),
            manufacturer VARCHAR(200),
            approval VARCHAR(100)
        )"""))
        db.session.execute(text(
            "INSERT INTO medicine (id, name, spec, dosage_form, manufacturer, approval) "
            "SELECT id, name, spec, dosage_form, manufacturer, approval FROM medicine_old"))
        db.session.execute(text("DROP TABLE medicine_old"))
        db.session.commit()

with app.app_context():
    db.create_all()
    _ensure_medicine_columns()
    admin = User.query.filter_by(username='admin').first()
    if not admin:
        admin = User(username='admin', real_name='管理员', is_admin=True)
        admin.set_password('admin123')
        db.session.add(admin)
        db.session.commit()
        print("默认管理员已创建: 用户名 admin, 密码 admin123")
    elif not admin.is_admin:
        admin.is_admin = True
        db.session.commit()
        print("已将现有 admin 用户升级为管理员")


# ----------------------------- 入口：只留管理后台 -----------------------------
@app.route('/')
def index():
    if current_user.is_authenticated:
        if getattr(current_user, 'is_admin', False):
            return redirect(url_for('admin_home'))
        logout_user()
    return redirect(url_for('login'))


# ----------------------------- 登录/登出 -----------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('admin_home'))
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            if not user.is_admin:
                flash('网页后台只给管理员用；普通账号请用 App 里的令牌', 'danger')
                return render_template('login.html')
            login_user(user)
            flash(f'欢迎回来，{user.real_name or user.username}！', 'success')
            return redirect(url_for('admin_home'))
        flash('用户名或密码错误', 'danger')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('已退出登录', 'info')
    return redirect(url_for('login'))

# ----------------------------- 管理员路由 -----------------------------
@app.route('/admin/user/add', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_add_user():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        real_name = request.form.get('real_name', '')
        if not username:
            flash('用户名不能为空', 'danger')
        elif not password:
            flash('密码不能为空', 'danger')
        elif User.query.filter_by(username=username).first():
            flash('用户名已存在', 'danger')
        else:
            user = User(username=username, real_name=real_name)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash(f'用户 {username} 添加成功', 'success')
            return redirect(url_for('admin_users'))
    return render_template('admin_user_form.html', title='添加用户', user=None)

@app.route('/admin/user/edit/<int:user_id>', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_edit_user(user_id):
    user = User.query.get_or_404(user_id)
    if request.method == 'POST':
        user.real_name = request.form.get('real_name', '')
        new_password = request.form.get('new_password')
        if new_password:
            user.set_password(new_password)
        db.session.commit()
        flash(f'用户 {user.username} 信息已更新', 'success')
        return redirect(url_for('admin_users'))
    return render_template('admin_user_form.html', title='编辑用户', user=user)

@app.route('/admin/user/delete/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash('不能删除自己', 'danger')
        return redirect(url_for('admin_users'))
    HealthRecord.query.filter_by(user_id=user.id).delete()
    ReportMessage.query.filter_by(user_id=user.id).delete()
    db.session.execute(text('delete from api_token where user_id = :uid'), {'uid': user.id})
    db.session.delete(user)
    db.session.commit()
    flash(f'用户 {user.username} 已删除（记录、令牌、申请也一起清了）', 'success')
    return redirect(url_for('admin_users'))

def _medicine_dup(name, spec, exclude_id=None):
    """同名＋同规格算重复（同名不同规格可以各存一条）。"""
    q = Medicine.query.filter(Medicine.name == name)
    if exclude_id is not None:
        q = q.filter(Medicine.id != exclude_id)
    for m in q.all():
        if (m.spec or '').strip() == (spec or '').strip():
            return True
    return False


def _medicine_fields_from_form():
    """表单里四栏选填项，空的存 None。"""
    out = {}
    for key in ('spec', 'dosage_form', 'manufacturer', 'approval'):
        v = (request.form.get(key) or '').strip()
        out[key] = v[:100] if v else None
    return out

@app.route('/admin/medicines')
@login_required
@admin_required
def admin_medicines():
    q = (request.args.get('q') or '').strip()
    query = Medicine.query
    if q:
        like = '%' + q + '%'
        query = query.filter(db.or_(Medicine.name.like(like), Medicine.spec.like(like),
                                    Medicine.manufacturer.like(like), Medicine.approval.like(like)))
    total = query.count()
    per_page = 20
    pages = max(1, (total + per_page - 1) // per_page)
    page = request.args.get('page', type=int) or 1
    page = max(1, min(page, pages))
    rows = query.order_by(Medicine.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
    medicines_with_seq = []
    for idx, med in enumerate(rows, start=1):
        medicines_with_seq.append({
            'id': med.id,
            'name': med.name,
            'spec': med.spec or '',
            'dosage_form': med.dosage_form or '',
            'manufacturer': med.manufacturer or '',
            'approval': med.approval or '',
            'seq': (page - 1) * per_page + idx
        })
    return render_template('admin_medicines.html', medicines=medicines_with_seq, q=q,
                           page=page, pages=pages, total=total, per_page=per_page)

@app.route('/admin/medicine/add', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_add_medicine():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        spec = (request.form.get('spec') or '').strip()
        if not name:
            flash('药品名称不能为空', 'danger')
        elif _medicine_dup(name, spec):
            flash('同名的药、同规格的已经有一条了：%s%s' % (name, ('（' + spec + '）') if spec else ''), 'danger')
        else:
            med = Medicine(name=name, **_medicine_fields_from_form())
            db.session.add(med)
            db.session.commit()
            flash(f'药品 {name} 添加成功', 'success')
            return redirect(url_for('admin_medicines'))
    existing = [{'id': m.id, 'name': m.name, 'spec': m.spec or ''} for m in Medicine.query.order_by(Medicine.id).all()]
    return render_template('admin_medicine_form.html', title='添加药品', medicine=None, existing=existing, med_id=0)

@app.route('/admin/medicine/edit/<int:id>', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_edit_medicine(id):
    med = Medicine.query.get_or_404(id)
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        spec = (request.form.get('spec') or '').strip()
        if not name:
            flash('药品名称不能为空', 'danger')
        elif _medicine_dup(name, spec, exclude_id=id):
            flash('同名的药、同规格的已经有一条了：%s%s' % (name, ('（' + spec + '）') if spec else ''), 'danger')
        else:
            med.name = name
            for key, val in _medicine_fields_from_form().items():
                setattr(med, key, val)
            db.session.commit()
            flash(f'药品 {name} 更新成功', 'success')
            return redirect(url_for('admin_medicines'))
    existing = [{'id': m.id, 'name': m.name, 'spec': m.spec or ''} for m in Medicine.query.order_by(Medicine.id).all()]
    return render_template('admin_medicine_form.html', title='编辑药品', medicine=med, existing=existing, med_id=med.id)

@app.route('/admin/medicine/delete/<int:id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_medicine(id):
    med = Medicine.query.get_or_404(id)
    db.session.delete(med)
    db.session.commit()
    flash(f'药品 {med.name} 已删除', 'success')
    return redirect(url_for('admin_medicines'))

@app.route('/admin')
@app.route('/admin/')
@login_required
@admin_required
def admin_home():
    """管理后台首页：五个入口摆一块。"""
    stats = {
        'users': User.query.count(),
        'medicines': Medicine.query.count(),
        'records': HealthRecord.query.count(),
    }
    return render_template('admin_home.html', stats=stats)

@app.route('/admin/records')
@login_required
@admin_required
def admin_records():
    user_id = request.args.get('user_id', type=int)
    start_date_str = request.args.get('start_date')
    end_date_str = request.args.get('end_date')
    query = HealthRecord.query
    if user_id:
        query = query.filter_by(user_id=user_id)
    query = apply_date_filters(query, start_date_str, end_date_str)
    total = query.count()
    per_page = 50
    pages = max(1, (total + per_page - 1) // per_page)
    page = request.args.get('page', type=int) or 1
    if page < 1:
        page = 1
    if page > pages:
        page = pages
    records = query.order_by(HealthRecord.date.desc()).offset((page - 1) * per_page).limit(per_page).all()
    users = User.query.all()
    selected_user = User.query.get(user_id) if user_id else None
    return render_template('admin_records.html', records=records, users=users, selected_user=selected_user,
                           page=page, pages=pages, total=total, per_page=per_page)

@app.route('/admin/export_all')
@login_required
@admin_required
def admin_export_all():
    user_id = request.args.get('user_id', type=int)
    start_date_str = request.args.get('start_date')
    end_date_str = request.args.get('end_date')
    query = HealthRecord.query
    if user_id:
        query = query.filter_by(user_id=user_id)
    query = apply_date_filters(query, start_date_str, end_date_str)
    records = query.order_by(HealthRecord.date.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(CSV_COLUMNS_ADMIN)
    for r in records:
        user = User.query.get(r.user_id)
        username = user.username if user else '未知'
        if r.record_type == 'bp':
            writer.writerow([
                username, '血压', r.date.strftime('%Y-%m-%d %H:%M'),
                r.systolic or '', r.diastolic or '', r.pulse or '',
                '', '', r.notes or ''
            ])
        else:
            bg_type_cn = BG_TYPE_MAP.get(r.bg_type, r.bg_type)
            writer.writerow([
                username, '血糖', r.date.strftime('%Y-%m-%d %H:%M'),
                '', '', '',
                bg_type_cn, r.glucose or '', r.notes or ''
            ])

    output.seek(0)
    parts = []
    if user_id:
        user = User.query.get(user_id)
        parts.append(user.username if user else 'unknown')
    if start_date_str:
        parts.append(f"from_{start_date_str.replace('-', '')}")
    if end_date_str:
        parts.append(f"to_{end_date_str.replace('-', '')}")
    if not parts:
        parts.append('all')
    filename = f"admin_export_{'_'.join(parts)}.csv"
    return Response(output, mimetype='text/csv', headers={'Content-Disposition': f'attachment; filename={filename}'})

# ----------------------------- App 专用 API -----------------------------
from api_v1 import init_api

init_api(app, db, User, HealthRecord, BG_TYPE_MAP, Medicine, ReportMessage)

# ----------------------------- 一个页面：建用户 + 发令牌 -----------------------------
@app.route('/admin/users', methods=['GET', 'POST'])
@app.route('/admin/quickuser', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_users():
    """一个页面搞定：建用户 + 发令牌 + 看令牌 + 吊销（/admin/users 和 /admin/quickuser 是同一个）。"""
    from sqlalchemy import text as _sqltext

    result = None
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'create':
            username = (request.form.get('username') or '').strip()
            real_name = (request.form.get('real_name') or '').strip()
            password = (request.form.get('password') or '').strip()
            device = (request.form.get('device') or 'app').strip() or 'app'
            is_admin = request.form.get('is_admin') == '1'
            if not username:
                flash('用户名不能空')
            elif User.query.filter_by(username=username).first():
                flash('这个用户名已经有人用了')
            else:
                if not password:
                    password = 'Hr' + secrets.token_urlsafe(9)
                u = User(username=username, real_name=real_name or username, is_admin=is_admin)
                u.set_password(password)
                db.session.add(u)
                db.session.commit()
                token = app.extensions['hr_api']['mint'](u, device)
                result = {'kind': 'create', 'username': u.username, 'real_name': u.real_name,
                          'password': password, 'token': token, 'device': device}

        elif action == 'mint':
            uid = request.form.get('user_id', type=int)
            device = (request.form.get('device') or 'app').strip() or 'app'
            u = db.session.get(User, uid) if uid else None
            if u is None:
                flash('选一个用户')
            else:
                token = app.extensions['hr_api']['mint'](u, device)
                result = {'kind': 'mint', 'username': u.username, 'real_name': u.real_name,
                          'password': None, 'token': token, 'device': device}

        elif action == 'revoke':
            token = (request.form.get('token') or '').strip()
            if token:
                app.extensions['hr_api']['revoke'](token)
                db.session.commit()
                flash('已吊销，那台手机需要重新填令牌')

    users = User.query.order_by(User.id).all()
    umap = {u.id: (u.real_name or u.username) for u in users}
    rows = []
    try:
        raw = db.session.execute(_sqltext(
            "select id, token, user_id, device, created_at, last_used_at, revoked "
            "from api_token order by id desc")).fetchall()
        for r in raw:
            last = r[5]
            if last is None:
                last_s = '没用过'
            elif hasattr(last, 'strftime'):
                last_s = last.strftime('%m-%d %H:%M')
            else:
                last_s = str(last)[:16]
            rows.append({
                'id': r[0],
                'token': r[1] or '',
                'token_short': (r[1] or '')[:12],
                'user': umap.get(r[2], r[2]),
                'device': r[3] or '',
                'last': last_s,
                'revoked': bool(r[6]),
            })
    except Exception:
        rows = []
    return render_template('admin_users.html', result=result, users=users, umap=umap, rows=rows)


if __name__ == '__main__':
    # 千万别在公网口上开 debug=True：Werkzeug 调试器能直接在服务端执行代码
    app.run(host='0.0.0.0', port=5000, debug=os.environ.get('FLASK_DEBUG') == '1')