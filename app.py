from flask import Flask,request,redirect,url_for,session,flash,render_template_string,Response
import sqlite3,os,secrets,hashlib,hmac,re,csv,io
from datetime import datetime
from urllib.parse import quote
D=os.path.dirname(os.path.abspath(__file__)); DB=os.path.join(D,"insaniyat_v6.db"); SF=os.path.join(D,".secret")
if os.path.exists(SF): KEY=open(SF).read().strip()
else:
 KEY=secrets.token_hex(32);open(SF,"w").write(KEY)
app=Flask(__name__);app.secret_key=KEY
HELP="923131733462"
C={"food":"خوراک / راشن","medical":"طبی مدد","education":"تعلیم","shelter":"رہائش","other":"دیگر"}
S={"new":"نئی","review":"زیرِ جانچ","approved":"منظور","paid":"امداد ادا ہوگئی","rejected":"مسترد"}
def db():
 x=sqlite3.connect(DB);x.row_factory=sqlite3.Row;return x
def ph(p,s=None):
 s=s or secrets.token_hex(16)
 return s+":"+hashlib.pbkdf2_hmac("sha256",p.encode(),s.encode(),240000).hex()
def check(p,h):
 try:
  s,v=h.split(":",1);return hmac.compare_digest(ph(p,s).split(":",1)[1],v)
 except:return False
def init():
 x=db();x.executescript("""
 CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,phone TEXT UNIQUE,name TEXT,pass TEXT,role TEXT,created TEXT);
 CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY,pid TEXT UNIQUE,uid INTEGER,country TEXT,city TEXT,cat TEXT,details TEXT,status TEXT,note TEXT,created TEXT);
 CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY,actor TEXT,action TEXT,created TEXT);
 """)
 if not x.execute("SELECT id FROM users WHERE role='admin'").fetchone():
  x.execute("INSERT INTO users(phone,name,pass,role,created) VALUES(?,?,?,?,?)",("admin","چیئرمین",ph("ChangeMe-123!"),"admin",datetime.now().isoformat()))
 x.commit();x.close()
def user():
 if not session.get("uid"):return None
 x=db();u=x.execute("SELECT * FROM users WHERE id=?",(session["uid"],)).fetchone();x.close();return u
def log(a,b):
 x=db();x.execute("INSERT INTO logs(actor,action,created) VALUES(?,?,?)",(a,b,datetime.now().isoformat(timespec="seconds")));x.commit();x.close()
def token():
 if "_csrf" not in session:session["_csrf"]=secrets.token_urlsafe(24)
 return session["_csrf"]
@app.context_processor
def ctx():return dict(csrf=token,cats=C,statuses=S,helpurl="https://wa.me/"+HELP)
@app.before_request
def csrf_check():
 if request.method=="POST":
  a=request.form.get("_csrf","");b=session.get("_csrf","")
  if not a or not b or not hmac.compare_digest(a,b):return "صفحہ دوبارہ کھول کر کوشش کریں۔",400
@app.after_request
def headers(r):
 r.headers["X-Content-Type-Options"]="nosniff";r.headers["X-Frame-Options"]="DENY";r.headers["Referrer-Policy"]="strict-origin-when-cross-origin";return r
BASE="""<!doctype html><html lang=ur dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>انسانیت اے آئی</title><style>body{font-family:Arial;background:#f3f6f5;margin:0;color:#18231f}header{background:#145b48;color:white;text-align:center;padding:15px}main{max-width:900px;margin:18px auto;padding:0 12px}.card{background:white;padding:17px;margin:12px 0;border-radius:12px;box-shadow:0 2px 9px #0001}input,select,textarea{width:100%;box-sizing:border-box;padding:11px;margin:7px 0 13px;border:1px solid #ccd5d0;border-radius:7px;font-size:16px}button,.btn{background:#145b48;color:white;padding:10px 14px;border:0;border-radius:7px;text-decoration:none;display:inline-block;margin:3px}table{width:100%;border-collapse:collapse}td,th{text-align:right;padding:8px;border-bottom:1px solid #ddd}.muted{color:#65716c;font-size:13px}</style><header><h2>انسانیت اے آئی</h2><p>انسانیت سب کے لیے</p></header><main>{% with m=get_flashed_messages() %}{% for z in m %}<div class=card>{{z}}</div>{% endfor %}{% endwith %}{{body|safe}}</main></html>"""
def page(b):return render_template_string(BASE,body=b)
def admin():u=user();return bool(u and u["role"]=="admin")
@app.route("/")
def home():
 u=user()
 b="<div class=card><h3>خوش آمدید</h3>"
 if u:b+=f"<p>السلام علیکم، {u['name']}</p><a class=btn href=/request/new>امداد کی درخواست</a><a class=btn href=/my>میری درخواستیں</a><a class=btn href=/logout>لاگ آؤٹ</a>"
 else:b+="<a class=btn href=/register>نیا اکاؤنٹ</a><a class=btn href=/login>لاگ اِن</a>"
 if admin():b+="<a class=btn href=/admin>چیئرمین ڈیش بورڈ</a>"
 b+=f"<p><a class=btn href='https://wa.me/{HELP}' target=_blank>واٹس ایپ ہیلپ لائن</a></p><p>ہیلپ لائن: 0313 1733462</p></div><div class=card>آپ کی درخواست عوامی طور پر ظاہر نہیں ہوگی۔ غیر ضروری حساس معلومات نہ دیں۔</div>"
 return page(b)
@app.route("/register",methods=["GET","POST"])
def register():
 if request.method=="POST":
  n=request.form.get("name","").strip();p=re.sub(r"[\\s()\\-]","",request.form.get("phone",""));w=request.form.get("password","")
  if len(n)<2 or len(p)<8 or len(p)>18 or not p.replace("+","").isdigit() or len(w)<10:
   flash("درست نام، موبائل نمبر اور کم از کم 10 حروف کا پاس ورڈ دیں۔");return redirect(url_for("register"))
  x=db()
  try:x.execute("INSERT INTO users(phone,name,pass,role,created) VALUES(?,?,?,?,?)",(p,n,ph(w),"user",datetime.now().isoformat()));x.commit()
  except sqlite3.IntegrityError:x.close();flash("یہ نمبر پہلے سے رجسٹرڈ ہے۔");return redirect(url_for("login"))
  uid=x.execute("SELECT id FROM users WHERE phone=?",(p,)).fetchone()["id"];x.close();session.clear();session["uid"]=uid;log(p,"نیا اکاؤنٹ");return redirect("/")
 b="""<div class=card><h3>نیا اکاؤنٹ بنائیں</h3><form method=post><input type=hidden name=_csrf value="{{csrf()}}"><label>نام</label><input name=name required maxlength=100><label>موبائل نمبر (ملکی کوڈ سمیت)</label><input name=phone placeholder="+923001234567" required><label>پاس ورڈ (کم از کم 10 حروف)</label><input name=password type=password minlength=10 required><button>اکاؤنٹ بنائیں</button></form><p class=muted>یہ ورژن SMS/واٹس ایپ OTP نہیں بھیجتا؛ نمبر کی ملکیت ابھی تصدیق نہیں ہوتی۔</p></div>"""
 return render_template_string(BASE,body=render_template_string(b))
@app.route("/login",methods=["GET","POST"])
def login():
 if request.method=="POST":
  p=request.form.get("phone","");w=request.form.get("password","");x=db();u=x.execute("SELECT * FROM users WHERE phone=?",(p,)).fetchone();x.close()
  if u and check(w,u["pass"]):session.clear();session["uid"]=u["id"];log(p,"لاگ اِن");return redirect("/")
  flash("نمبر یا پاس ورڈ درست نہیں۔")
 b="""<div class=card><h3>لاگ اِن</h3><form method=post><input type=hidden name=_csrf value="{{csrf()}}"><label>موبائل نمبر</label><input name=phone required><label>پاس ورڈ</label><input type=password name=password required><button>داخل ہوں</button></form><p>پاس ورڈ بھولنے پر ہیلپ لائن سے رابطہ کریں۔ اپنا پاس ورڈ کسی کو نہ دیں۔</p></div>"""
 return render_template_string(BASE,body=render_template_string(b))
@app.route("/logout")
def logout():session.clear();return redirect("/")
@app.route("/request/new",methods=["GET","POST"])
def newreq():
 u=user()
 if not u:return redirect("/login")
 if request.method=="POST":
  co=request.form.get("country","").strip();ci=request.form.get("city","").strip();cat=request.form.get("cat","");d=request.form.get("details","").strip()
  if not co or not ci or cat not in C or len(d)<10:flash("تمام ضروری معلومات درست دیں۔");return redirect("/request/new")
  pid="IA-"+secrets.token_hex(4).upper();x=db();x.execute("INSERT INTO requests(pid,uid,country,city,cat,details,status,created) VALUES(?,?,?,?,?,?,'new',?)",(pid,u["id"],co,ci,cat,d,datetime.now().isoformat()));x.commit();x.close();log(u["phone"],"درخواست جمع: "+pid);flash("درخواست جمع ہوگئی۔ شناختی نمبر: "+pid);return redirect("/my")
 b="""<div class=card><h3>امداد کی درخواست</h3><form method=post><input type=hidden name=_csrf value="{{csrf()}}"><label>ملک</label><input name=country required><label>شہر / علاقہ</label><input name=city required><label>ضرورت</label><select name=cat>{% for k,v in cats.items() %}<option value="{{k}}">{{v}}</option>{% endfor %}</select><label>تفصیل</label><textarea name=details rows=5 maxlength=2000 required></textarea><button>درخواست جمع کریں</button></form><p class=muted>شناختی کارڈ نمبر، بینک پاس ورڈ یا غیر ضروری حساس معلومات یہاں نہ لکھیں۔</p></div>"""
 return render_template_string(BASE,body=render_template_string(b))
@app.route("/my")
def my():
 u=user()
 if not u:return redirect("/login")
 x=db();rr=x.execute("SELECT * FROM requests WHERE uid=? ORDER BY id DESC",(u["id"],)).fetchall();x.close()
 b="<div class=card><h3>میری درخواستیں</h3>"
 if not rr:b+="<p>ابھی کوئی درخواست نہیں۔</p>"
 else:
  b+="<table><tr><th>شناختی نمبر</th><th>ضرورت</th><th>حالت</th><th>تاریخ</th></tr>"
  for r in rr:b+=f"<tr><td>{r['pid']}</td><td>{C[r['cat']]}</td><td>{S[r['status']]}</td><td>{r['created'][:10]}</td></tr>"
  b+="</table>"
 return page(b+"<a class=btn href=/request/new>نئی درخواست</a></div>")
@app.route("/admin/login",methods=["GET","POST"])
def alogin():
 if request.method=="POST":
  p=request.form.get("phone","");w=request.form.get("password","");x=db();u=x.execute("SELECT * FROM users WHERE phone=? AND role='admin'",(p,)).fetchone();x.close()
  if u and check(w,u["pass"]):session.clear();session["uid"]=u["id"];log(p,"چیئرمین لاگ اِن");return redirect("/admin")
  flash("ایڈمن شناخت یا پاس ورڈ غلط ہے۔")
 b="""<div class=card><h3>چیئرمین لاگ اِن</h3><form method=post><input type=hidden name=_csrf value="{{csrf()}}"><label>ایڈمن شناخت</label><input name=phone value=admin><label>پاس ورڈ</label><input type=password name=password><button>داخل ہوں</button></form></div>"""
 return render_template_string(BASE,body=render_template_string(b))
@app.route("/admin")
def dashboard():
 if not admin():return redirect("/admin/login")
 x=db();rr=x.execute("SELECT r.*,u.name,u.phone FROM requests r JOIN users u ON u.id=r.uid ORDER BY r.id DESC").fetchall();uc=x.execute("SELECT COUNT(*) n FROM users WHERE role='user'").fetchone()["n"];logs=x.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 20").fetchall();x.close()
 b=f"<div class=card><h3>چیئرمین ڈیش بورڈ</h3><p>صارفین: {uc} | درخواستیں: {len(rr)}</p><a class=btn href=/admin/password>پاس ورڈ تبدیل کریں</a><a class=btn href=/admin/export>رپورٹ</a><a class=btn href=/logout>لاگ آؤٹ</a></div><div class=card><h3>درخواستیں</h3><table><tr><th>شناخت / نام</th><th>علاقہ</th><th>ضرورت</th><th>حالت</th><th></th></tr>"
 for r in rr:b+=f"<tr><td>{r['pid']}<br>{r['name']}<br>{r['phone']}</td><td>{r['city']}, {r['country']}</td><td>{C[r['cat']]}</td><td>{S[r['status']]}</td><td><a class=btn href=/admin/item/{r['id']}>دیکھیں</a></td></tr>"
 b+="</table></div><div class=card><h3>حالیہ سرگرمیاں</h3><ul>"
 for l in logs:b+=f"<li>{l['created']} — {l['actor']} — {l['action']}</li>"
 return page(b+"</ul></div>")
@app.route("/admin/item/<int:i>",methods=["GET","POST"])
def item(i):
 if not admin():return redirect("/admin/login")
 x=db();r=x.execute("SELECT r.*,u.name,u.phone FROM requests r JOIN users u ON u.id=r.uid WHERE r.id=?",(i,)).fetchone()
 if not r:x.close();return "درخواست نہیں ملی",404
 if request.method=="POST":
  s=request.form.get("status");note=request.form.get("note","")[:500]
  if s not in S:x.close();return "غلط حالت",400
  x.execute("UPDATE requests SET status=?,note=? WHERE id=?",(s,note,i));x.commit();x.close();log(user()["phone"],"حالت تبدیل: "+S[s]);flash("محفوظ ہوگیا۔");return redirect("/admin")
 x.close()
 b=f"""<div class=card><h3>{r['pid']}</h3><p>نام: {r['name']} | فون: {r['phone']}</p><p>مقام: {r['city']}, {r['country']}</p><p>ضرورت: {C[r['cat']]}</p><p>{r['details']}</p><form method=post><input type=hidden name=_csrf value="__CSRF_TOKEN__"><label>حالت</label><select name=status>"""
 for k,v in S.items():b+=f"<option value='{k}' {'selected' if r['status']==k else ''}>{v}</option>"
 b+="</select><label>اندرونی نوٹ</label><textarea name=note>{}</textarea><button>محفوظ کریں</button></form><a class=btn href=/admin>واپس</a></div>".format(r["note"] or "")
 return render_template_string(BASE,body=b.replace("__CSRF_TOKEN__",token()))
@app.route("/admin/password",methods=["GET","POST"])
def apass():
 if not admin():return redirect("/admin/login")
 u=user()
 if request.method=="POST":
  old=request.form.get("old","");new=request.form.get("new","")
  if not check(old,u["pass"]) or len(new)<12:flash("پرانا پاس ورڈ غلط یا نیا پاس ورڈ 12 حروف سے کم ہے۔");return redirect("/admin/password")
  x=db();x.execute("UPDATE users SET pass=? WHERE id=?",(ph(new),u["id"]));x.commit();x.close();log("admin","چیئرمین پاس ورڈ تبدیل");flash("پاس ورڈ تبدیل ہوگیا۔");return redirect("/admin")
 b="""<div class=card><h3>چیئرمین پاس ورڈ تبدیل کریں</h3><form method=post><input type=hidden name=_csrf value="{{csrf()}}"><label>پرانا پاس ورڈ</label><input type=password name=old><label>نیا پاس ورڈ (12+ حروف)</label><input type=password name=new minlength=12><button>محفوظ کریں</button></form></div>"""
 return render_template_string(BASE,body=render_template_string(b))
@app.route("/admin/export")
def export():
 if not admin():return redirect("/admin/login")
 x=db();rr=x.execute("SELECT r.pid,u.name,u.phone,r.country,r.city,r.cat,r.details,r.status,r.created FROM requests r JOIN users u ON u.id=r.uid").fetchall();x.close()
 f=io.StringIO();w=csv.writer(f);w.writerow(["ID","Name","Phone","Country","City","Category","Details","Status","Created"])
 for r in rr:w.writerow([r["pid"],r["name"],r["phone"],r["country"],r["city"],C[r["cat"]],r["details"],S[r["status"]],r["created"]])
 return Response("\\ufeff"+f.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=insaniyat_v6.csv"})
init()
if __name__=="__main__":app.run(host="127.0.0.1",port=5000,debug=False)
