import os, sqlite3, secrets, hashlib, hmac, time
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, render_template, flash, abort
from werkzeug.middleware.proxy_fix import ProxyFix

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(APP_DIR, "insaniyat.db"))
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "")
if not app.secret_key:
    # Local testing only. A permanent random SECRET_KEY must be set on hosting.
    app.secret_key = "LOCAL-ONLY-" + "change-this-before-deployment"
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=1024 * 1024,
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

STATUSES = {"new":"نئی", "review":"جانچ جاری", "approved":"منظور", "rejected":"مسترد", "paid":"امداد پہنچا دی گئی"}
CATEGORIES = ["راشن", "علاج", "تعلیم", "رہائش", "ہنگامی مدد", "دیگر"]

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None: conn.close()

def init_db():
    with app.app_context():
        d = db()
        d.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL UNIQUE,
          pass_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
          active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS requests(
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
          country TEXT NOT NULL, city TEXT NOT NULL, category TEXT NOT NULL,
          details TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new',
          assigned_to INTEGER REFERENCES users(id), admin_note TEXT DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS alerts(
          id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL,
          request_id INTEGER, seen INTEGER NOT NULL DEFAULT 0,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS audit(
          id INTEGER PRIMARY KEY, actor_id INTEGER, action TEXT NOT NULL,
          target_type TEXT, target_id INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS login_attempts(
          id INTEGER PRIMARY KEY, phone TEXT NOT NULL, attempted_at INTEGER NOT NULL
        );
        """)
        d.commit()

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return salt.hex() + "$" + digest.hex()

def check_password(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 310000)
        return hmac.compare_digest(actual.hex(), digest_hex)
    except Exception: return False

def csrf_token():
    if "_csrf" not in session: session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]
app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["statuses"] = STATUSES
app.jinja_env.globals["categories"] = CATEGORIES

@app.before_request
def protect_posts():
    if request.method == "POST":
        token = session.get("_csrf", "")
        supplied = request.form.get("_csrf", "")
        if not token or not supplied or not hmac.compare_digest(token, supplied):
            abort(400, "درخواست کی تصدیق نہیں ہو سکی۔ صفحہ دوبارہ کھولیں۔")

def current_user():
    uid = session.get("uid")
    return db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone() if uid else None

@app.context_processor
def inject_user():
    return {"current_user": current_user()}

def login_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not current_user(): flash("پہلے لاگ اِن کریں۔", "warning"); return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapped

def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapped(*a, **kw):
            u = current_user()
            if not u or u["role"] not in roles: abort(403)
            return fn(*a, **kw)
        return wrapped
    return deco

def audit(action, target_type=None, target_id=None):
    u = current_user()
    db().execute("INSERT INTO audit(actor_id,action,target_type,target_id) VALUES(?,?,?,?)",
                 (u["id"] if u else None, action, target_type, target_id))
    db().commit()

def alert_admin(title, body, request_id=None):
    db().execute("INSERT INTO alerts(title,body,request_id) VALUES(?,?,?)", (title, body, request_id))
    db().commit()

@app.get("/")
def home():
    return render_template("home.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        name=request.form.get("name","").strip()[:80]
        phone=request.form.get("phone","").strip()[:25]
        password=request.form.get("password","")
        if len(name)<2 or len(phone)<7 or len(password)<12:
            flash("نام، درست موبائل نمبر اور کم از کم 12 حروف کا پاس ورڈ درج کریں۔","danger")
        else:
            try:
                db().execute("INSERT INTO users(name,phone,pass_hash) VALUES(?,?,?)",(name,phone,hash_password(password)))
                db().commit(); flash("اکاؤنٹ بن گیا۔ اب لاگ اِن کریں۔","success"); return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("یہ موبائل نمبر پہلے رجسٹر ہے۔","danger")
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        phone=request.form.get("phone","").strip()
        now=int(time.time())
        d=db()
        d.execute("DELETE FROM login_attempts WHERE attempted_at<?",(now-900,))
        attempts=d.execute("SELECT COUNT(*) n FROM login_attempts WHERE phone=? AND attempted_at>?",(phone,now-900)).fetchone()["n"]
        user=d.execute("SELECT * FROM users WHERE phone=? AND active=1",(phone,)).fetchone()
        ok = user and attempts < 8 and check_password(request.form.get("password",""),user["pass_hash"])
        if ok:
            session.clear(); session["uid"]=user["id"]; session["_csrf"]=secrets.token_urlsafe(32)
            audit("login"); return redirect(url_for("dashboard"))
        d.execute("INSERT INTO login_attempts(phone,attempted_at) VALUES(?,?)",(phone,now)); d.commit()
        flash("لاگ اِن درست نہیں ہوا۔ کچھ دیر بعد دوبارہ کوشش کریں۔","danger")
    return render_template("login.html")

@app.get("/logout")
@login_required
def logout():
    audit("logout"); session.clear(); return redirect(url_for("home"))

@app.get("/dashboard")
@login_required
def dashboard():
    u=current_user()
    rows=db().execute("SELECT * FROM requests WHERE user_id=? ORDER BY id DESC",(u["id"],)).fetchall()
    return render_template("dashboard.html", rows=rows)

@app.route("/request", methods=["GET","POST"])
@login_required
def new_request():
    if request.method=="POST":
        country=request.form.get("country","").strip()[:60]
        city=request.form.get("city","").strip()[:60]
        category=request.form.get("category","")
        details=request.form.get("details","").strip()[:1500]
        if not country or not city or category not in CATEGORIES or len(details)<10:
            flash("تمام ضروری خانے درست طریقے سے پُر کریں۔","danger")
        else:
            d=db()
            cur=d.execute("INSERT INTO requests(user_id,country,city,category,details) VALUES(?,?,?,?,?)",
                          (current_user()["id"],country,city,category,details))
            d.commit()
            alert_admin("نئی امدادی درخواست",f"درخواست نمبر {cur.lastrowid} موصول ہوئی ہے۔",cur.lastrowid)
            audit("request_created","request",cur.lastrowid)
            flash("درخواست موصول ہوگئی۔ آپ اس کا اسٹیٹس اپنے اکاؤنٹ میں دیکھ سکتے ہیں۔","success")
            return redirect(url_for("dashboard"))
    return render_template("request.html")

@app.get("/admin")
@roles_required("owner","verifier")
def admin():
    u=current_user()
    if u["role"]=="owner":
        rows=db().execute("""SELECT r.*,u.name requester,u.phone requester_phone,
          a.name assigned_name FROM requests r JOIN users u ON u.id=r.user_id
          LEFT JOIN users a ON a.id=r.assigned_to ORDER BY r.id DESC""").fetchall()
        alerts=db().execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 100").fetchall()
    else:
        rows=db().execute("""SELECT r.*,u.name requester,u.phone requester_phone,
          a.name assigned_name FROM requests r JOIN users u ON u.id=r.user_id
          LEFT JOIN users a ON a.id=r.assigned_to WHERE r.assigned_to=? ORDER BY r.id DESC""",(u["id"],)).fetchall()
        alerts=[]
    return render_template("admin.html",rows=rows,alerts=alerts,owner=u["role"]=="owner")

@app.post("/admin/request/<int:rid>")
@roles_required("owner","verifier")
def update_request(rid):
    d=db(); r=d.execute("SELECT * FROM requests WHERE id=?",(rid,)).fetchone()
    if not r: abort(404)
    u=current_user()
    if u["role"]!="owner" and r["assigned_to"]!=u["id"]: abort(403)
    status=request.form.get("status","")
    note=request.form.get("note","").strip()[:500]
    if status not in STATUSES: abort(400)
    d.execute("UPDATE requests SET status=?,admin_note=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",(status,note,rid))
    d.commit(); audit("request_updated","request",rid)
    alert_admin("درخواست میں تبدیلی",f"درخواست نمبر {rid} کا اسٹیٹس تبدیل ہوا: {STATUSES[status]}",rid)
    flash("درخواست اپ ڈیٹ ہوگئی۔","success")
    return redirect(url_for("admin"))

@app.post("/admin/alert-seen/<int:aid>")
@roles_required("owner")
def alert_seen(aid):
    db().execute("UPDATE alerts SET seen=1 WHERE id=?",(aid,)); db().commit()
    return redirect(url_for("admin"))

@app.get("/admin/audit")
@roles_required("owner")
def audit_log():
    rows=db().execute("""SELECT audit.*,users.name actor_name FROM audit
      LEFT JOIN users ON users.id=audit.actor_id ORDER BY audit.id DESC LIMIT 500""").fetchall()
    return render_template("audit.html",rows=rows)

@app.get("/health")
def health(): return {"status":"ok"}

# One-time owner creation: set OWNER_PHONE and OWNER_PASSWORD before first launch.
def ensure_owner():
    phone=os.environ.get("OWNER_PHONE","").strip()
    password=os.environ.get("OWNER_PASSWORD","")
    if phone and len(password)>=16:
        with app.app_context():
            d=db()
            found=d.execute("SELECT id FROM users WHERE phone=?",(phone,)).fetchone()
            if not found:
                d.execute("INSERT INTO users(name,phone,pass_hash,role) VALUES(?,?,?,'owner')",
                          (os.environ.get("OWNER_NAME","Project Owner")[:80],phone,hash_password(password)))
                d.commit()

init_db()
ensure_owner()

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["X-Frame-Options"]="DENY"
    response.headers["Referrer-Policy"]="same-origin"
    response.headers["Permissions-Policy"]="camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"]="default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    return response

if __name__=="__main__":
    app.run(host="127.0.0.1",port=5000,debug=False)
