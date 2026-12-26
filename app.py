import hashlib, hmac, os, secrets, time
from contextlib import asynccontextmanager
from pathlib import Path
import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, UploadFile, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = Path(__file__).parent
load_dotenv(BASE / ".env")
DB = dict(host=os.getenv("DB_HOST", "localhost"), port=os.getenv("DB_PORT", "5432"),
          user=os.getenv("DB_USER", "postgres"), password=os.getenv("DB_PASSWORD", "2082006"))
NAME = os.getenv("DB_NAME", "Labees")

def connect():
    return psycopg.connect(**DB, dbname=NAME, row_factory=dict_row)

def db():
    with connect() as c:  # commits on success, rolls back on error
        yield c

Db = Depends(db, scope="function")

def one(c, q, *a):
    return c.execute(q, a).fetchone()

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def add_product(c, store_id, p, image=None, status="pending"):
    pid = one(c, "INSERT INTO products(store_id,name_ar,name_en,category,price,image,status) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
              store_id, p.name_ar, p.name_en, p.category, p.price, image, status)["id"]
    for size in p.sizes:
        c.execute("INSERT INTO variants(product_id,size,color,stock) VALUES(%s,%s,%s,%s)", (pid, size, p.color, p.stock))
    return pid

@asynccontextmanager
async def lifespan(_):
    with psycopg.connect(**DB, dbname="postgres", autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_database WHERE datname=%s", (NAME,)).fetchone():
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(NAME)))
    with connect() as c:
        c.execute((BASE / "schema.sql").read_text(encoding="utf-8"))
        email, pw = os.getenv("ADMIN_EMAIL"), os.getenv("ADMIN_PASSWORD")
        if email and pw and not one(c, "SELECT 1 FROM users WHERE role='admin'"):
            c.execute("INSERT INTO users(email,pw,role) VALUES(%s,%s,'admin')", (email, hash_pw(pw)))
        if os.getenv("SEED_SAMPLE") == "1" and not one(c, "SELECT 1 FROM products"):
            sid = one(c, "INSERT INTO stores(name) VALUES('متجر تجريبي') RETURNING id")["id"]
            add_product(c, sid, ProductIn(name_ar="جاكيت أسود", name_en="Black jacket", category="men",
                        price=65000, sizes=["M", "L", "XL"], color="أسود", stock=5), "/static/jacket.webp", "approved")
    yield

app = FastAPI(title="LABEES", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"))

class Login(BaseModel):
    email: str = Field(max_length=120)
    password: str = Field(min_length=8, max_length=128)

class Merchant(Login):
    store: str = Field(min_length=2, max_length=60)

class ProductIn(BaseModel):
    name_ar: str = Field(min_length=2, max_length=100)
    name_en: str = Field(min_length=2, max_length=100)
    category: str = Field(pattern="^(men|women|kids|shoes)$")
    price: int = Field(gt=0, le=10_000_000)
    sizes: list[str] = Field(min_length=1, max_length=20)
    color: str = Field(min_length=1, max_length=30)
    stock: int = Field(ge=0, le=10000)

class Line(BaseModel):
    variant_id: int
    qty: int = Field(gt=0, le=20)

class OrderIn(BaseModel):
    name: str = Field(min_length=3, max_length=80)
    phone: str = Field(pattern=r"^01[0125]\d{8}$")
    address: str = Field(min_length=10, max_length=300)
    items: list[Line] = Field(min_length=1, max_length=30)
    use_reward: bool = False

def user(role):
    def check(authorization: str = Header(""), c=Db):
        u = one(c, "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=%s AND s.expires>now()",
                digest(authorization.removeprefix("Bearer ")))
        if not u or u["role"] not in role.split("|") or (u["store_id"] and not one(c, "SELECT 1 FROM stores WHERE id=%s AND active", u["store_id"])):
            raise HTTPException(403, "Forbidden")
        return u
    return Depends(check, scope="function")

tries: dict[str, list[float]] = {}

@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")

@app.post("/api/login")
def login(d: Login, request: Request, c=Db):
    ip, now = request.client.host, time.time()
    recent = [t for t in tries.get(ip, []) if now - t < 60]
    if len(recent) >= 5:
        raise HTTPException(429, "Too many attempts")
    tries[ip] = recent + [now]
    u = one(c, "SELECT * FROM users WHERE email=%s", d.email)
    if not u or not hmac.compare_digest(hash_pw(d.password, bytes.fromhex(u["pw"].split(":")[0])), u["pw"]):
        raise HTTPException(401, "Wrong email or password")
    token = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES(%s,%s,now()+interval '1 day')", (digest(token), u["id"]))
    return {"token": token, "role": u["role"]}

def listing(c, status):
    rows = c.execute("SELECT p.*, s.name AS store, s.logo FROM products p JOIN stores s ON s.id=p.store_id WHERE status=%s AND s.active ORDER BY p.id DESC", (status,)).fetchall()
    for p in rows:
        p["variants"] = c.execute("SELECT id,size,color,stock FROM variants WHERE product_id=%s ORDER BY id", (p["id"],)).fetchall()
        p["images"] = [r["url"] for r in c.execute("SELECT url FROM product_images WHERE product_id=%s ORDER BY id", (p["id"],))]
    return rows

@app.get("/api/products")
def products(c=Db):
    return {"products": listing(c, "approved"), "fee": one(c, "SELECT value FROM settings WHERE key='fee'")["value"]}

@app.post("/api/orders", status_code=201)
def order(d: OrderIn, authorization: str = Header(""), c=Db):
    me = one(c, "SELECT user_id FROM sessions WHERE token=%s AND expires>now()", digest(authorization.removeprefix("Bearer ")))
    fee = one(c, "SELECT value FROM settings WHERE key='fee'")["value"]
    oid = one(c, "INSERT INTO orders(name,phone,address,fee,user_id) VALUES(%s,%s,%s,%s,%s) RETURNING id", d.name, d.phone, d.address, fee, me and me["user_id"])["id"]
    total = fee
    for line in sorted(d.items, key=lambda x: x.variant_id):
        row = one(c, """UPDATE variants v SET stock=stock-%s FROM products p WHERE v.id=%s AND v.stock>=%s
                        AND p.id=v.product_id AND p.status='approved'
                        AND EXISTS(SELECT 1 FROM stores s WHERE s.id=p.store_id AND s.active) RETURNING COALESCE(p.sale,p.price) AS price, p.store_id""", line.qty, line.variant_id, line.qty)
        if not row:
            raise HTTPException(409, "Unavailable")
        c.execute("INSERT INTO items(order_id,store_id,variant_id,qty,price) VALUES(%s,%s,%s,%s,%s)",
                  (oid, row["store_id"], line.variant_id, line.qty, row["price"]))
        total += row["price"] * line.qty
    if d.use_reward:
        # the row lock stops two parallel orders from spending the same reward
        owner = me and one(c, "SELECT id FROM users WHERE id=%s AND role='customer' FOR UPDATE", me["user_id"])
        if not owner or loyalty(c, owner["id"])["available"] < 1:
            raise HTTPException(409, "No reward")
        free = one(c, "SELECT id, price FROM items WHERE order_id=%s AND price<=%s ORDER BY price DESC LIMIT 1", oid, REWARD_MAX)
        if not free:
            raise HTTPException(409, "No eligible item")
        c.execute("UPDATE items SET reward=TRUE WHERE id=%s", (free["id"],))
        total -= free["price"]
    c.execute("UPDATE orders SET total=%s WHERE id=%s", (total, oid))
    return {"id": oid, "total": total}

@app.post("/api/admin/merchants", status_code=201)
def merchant(d: Merchant, c=Db, _=user("admin")):
    if one(c, "SELECT 1 FROM users WHERE email=%s", d.email):
        raise HTTPException(409, "Email used")
    sid = one(c, "INSERT INTO stores(name) VALUES(%s) RETURNING id", d.store)["id"]
    c.execute("INSERT INTO users(email,pw,role,store_id) VALUES(%s,%s,'merchant',%s)", (d.email, hash_pw(d.password), sid))
    return {"ok": True}

@app.get("/api/admin/pending")
def pending(c=Db, _=user("admin")):
    return listing(c, "pending")

@app.post("/api/admin/products/{pid}/{status}")
def review(pid: int, status: str, c=Db, _=user("admin")):
    if status not in ("approved", "rejected"):
        raise HTTPException(422, "Bad status")
    c.execute("UPDATE products SET status=%s WHERE id=%s", (status, pid))
    return {"ok": True}

@app.post("/api/merchant/products", status_code=201)
def submit(p: ProductIn, c=Db, u=user("merchant")):
    return {"id": add_product(c, u["store_id"], p)}

def image_ext(data: bytes):
    if data.startswith(b"\xff\xd8\xff"): return "jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"): return "png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP": return "webp"

@app.get("/api/merchant/products")
def mine(c=Db, u=user("merchant")):
    return c.execute("SELECT id,name_ar,price,sale,image,status FROM products WHERE store_id=%s ORDER BY id DESC", (u["store_id"],)).fetchall() and [
        dict(p, variants=c.execute("SELECT id,size,color,stock FROM variants WHERE product_id=%s ORDER BY id", (p["id"],)).fetchall())
        for p in c.execute("SELECT id,name_ar,price,sale,image,status FROM products WHERE store_id=%s ORDER BY id DESC", (u["store_id"],)).fetchall()]

@app.post("/api/merchant/products/{pid}/image")
def upload(pid: int, photo: UploadFile = File(), c=Db, u=user("merchant")):
    if not one(c, "SELECT 1 FROM products WHERE id=%s AND store_id=%s", pid, u["store_id"]):
        raise HTTPException(404, "Not found")
    url = save_file(photo)
    # a new photo must be reviewed again
    c.execute("UPDATE products SET image=%s, status='pending' WHERE id=%s", (url, pid))
    return {"ok": True}

class Value(BaseModel):
    value: int = Field(ge=0, le=10_000_000)

NEXT = {"new": ["preparing", "cancelled"], "preparing": ["shipped", "cancelled"], "shipped": ["delivered", "cancelled"]}

@app.get("/api/orders")
def orders(c=Db, u=user("admin|merchant")):
    admin = u["role"] == "admin"
    rows = c.execute("""SELECT i.id, i.order_id, i.qty, i.price, i.status, i.reward, p.name_ar, v.size, v.color, s.name AS store,
        o.name AS customer, o.phone, o.address, o.total, o.created FROM items i JOIN orders o ON o.id=i.order_id
        JOIN variants v ON v.id=i.variant_id JOIN products p ON p.id=v.product_id JOIN stores s ON s.id=i.store_id
        WHERE %s OR i.store_id=%s ORDER BY i.id DESC LIMIT 100""", (admin, u["store_id"])).fetchall()
    for r in rows:
        r["next"] = NEXT.get(r["status"], [])
        if not admin:  # customer data stays with the platform
            for key in ("customer", "phone", "address", "total"):
                del r[key]
    return rows

@app.post("/api/items/{item_id}/{status}")
def set_status(item_id: int, status: str, c=Db, u=user("admin|merchant")):
    item = one(c, "SELECT * FROM items WHERE id=%s FOR UPDATE", item_id)
    if not item or (u["role"] == "merchant" and item["store_id"] != u["store_id"]):
        raise HTTPException(404, "Not found")
    if status not in NEXT.get(item["status"], []):
        raise HTTPException(409, "Not allowed")
    c.execute("UPDATE items SET status=%s WHERE id=%s", (status, item_id))
    if status == "cancelled":
        c.execute("UPDATE variants SET stock=stock+%s WHERE id=%s", (item["qty"], item["variant_id"]))
    return {"ok": True}

@app.post("/api/products/{pid}/price")
def set_price(pid: int, d: Value, c=Db, u=user("admin|merchant")):
    if d.value == 0:
        raise HTTPException(422, "Price must be positive")
    done = c.execute("UPDATE products SET price=%s, sale=CASE WHEN sale<%s THEN sale END WHERE id=%s AND (%s OR store_id=%s)", (d.value, d.value, pid, u["role"] == "admin", u["store_id"]))
    if not done.rowcount:
        raise HTTPException(404, "Not found")
    return {"ok": True}

@app.post("/api/variants/{vid}/stock")
def set_stock(vid: int, d: Value, c=Db, u=user("merchant")):
    done = c.execute("UPDATE variants v SET stock=%s FROM products p WHERE v.id=%s AND p.id=v.product_id AND p.store_id=%s", (d.value, vid, u["store_id"]))
    if not done.rowcount:
        raise HTTPException(404, "Not found")
    return {"ok": True}

@app.get("/api/admin/overview")
def overview(c=Db, _=user("admin")):
    stats = one(c, """SELECT (SELECT count(*) FROM stores) AS stores, (SELECT count(*) FROM products) AS products,
        (SELECT count(*) FROM orders) AS orders, (SELECT count(DISTINCT phone) FROM orders) AS customers,
        (SELECT COALESCE(sum(price*qty - CASE WHEN reward THEN price ELSE 0 END),0) FROM items WHERE status='delivered') AS sales,
        (SELECT value FROM settings WHERE key='fee') AS fee""")
    return {**stats, "shops": c.execute("SELECT id,name,active,logo,description FROM stores ORDER BY id").fetchall(),
            "live": listing(c, "approved")}

@app.post("/api/admin/stores/{sid}/toggle")
def toggle(sid: int, c=Db, _=user("admin")):
    c.execute("UPDATE stores SET active = NOT active WHERE id=%s", (sid,))
    return {"ok": True}

@app.post("/api/admin/fee")
def set_fee(d: Value, c=Db, _=user("admin")):
    c.execute("UPDATE settings SET value=%s WHERE key='fee'", (d.value,))
    return {"ok": True}

class Register(Login):
    name: str = Field(min_length=2, max_length=60)

@app.post("/api/register", status_code=201)
def register(d: Register, request: Request, c=Db):
    key, now = "reg:" + request.client.host, time.time()
    recent = [t for t in tries.get(key, []) if now - t < 600]
    if len(recent) >= 5:
        raise HTTPException(429, "Too many attempts")
    tries[key] = recent + [now]
    # public sign-up always creates a customer
    row = one(c, "INSERT INTO users(email,pw,role,name) VALUES(%s,%s,'customer',%s) ON CONFLICT DO NOTHING RETURNING id",
              d.email, hash_pw(d.password), d.name)
    if not row:
        raise HTTPException(409, "Email used")
    return {"ok": True}

REWARD_MAX = 50_000  # 500 EGP, in piasters

def loyalty(c, uid):
    done = one(c, """SELECT count(*) AS n FROM orders o WHERE o.user_id=%s
        AND EXISTS(SELECT 1 FROM items WHERE order_id=o.id AND status='delivered')
        AND NOT EXISTS(SELECT 1 FROM items WHERE order_id=o.id AND status NOT IN ('delivered','cancelled'))
        AND NOT EXISTS(SELECT 1 FROM items WHERE order_id=o.id AND reward AND status<>'cancelled')""", uid)["n"]
    used = one(c, """SELECT count(*) AS n FROM items i JOIN orders o ON o.id=i.order_id
        WHERE o.user_id=%s AND i.reward AND i.status<>'cancelled'""", uid)["n"]
    available = max(done // 5 - used, 0)
    return {"filled": 5 if available else done % 5, "available": available}

@app.get("/api/my-orders")
def my_orders(c=Db, u=user("customer")):
    rows = c.execute("SELECT id,total,created FROM orders WHERE user_id=%s ORDER BY id DESC", (u["id"],)).fetchall()
    for o in rows:
        o["items"] = c.execute("""SELECT p.name_ar, p.name_en, v.size, i.qty, i.status, i.reward, s.name AS store
            FROM items i JOIN variants v ON v.id=i.variant_id JOIN products p ON p.id=v.product_id
            JOIN stores s ON s.id=i.store_id WHERE i.order_id=%s ORDER BY i.id""", (o["id"],)).fetchall()
    return {"orders": rows, "loyalty": loyalty(c, u["id"])}

def save_file(photo: UploadFile) -> str:
    data = photo.file.read(10_000_001)
    ext = image_ext(data)
    if len(data) > 10_000_000 or not ext:
        raise HTTPException(422, "JPG, PNG or WEBP up to 10MB")
    folder = BASE / "static" / "uploads"
    folder.mkdir(exist_ok=True)
    name = f"{secrets.token_hex(16)}.{ext}"
    (folder / name).write_bytes(data)
    return f"/static/uploads/{name}"

@app.post("/api/merchant/products/{pid}/gallery")
def gallery(pid: int, photo: UploadFile = File(), c=Db, u=user("merchant")):
    if not one(c, "UPDATE products SET status='pending' WHERE id=%s AND store_id=%s RETURNING id", pid, u["store_id"]):
        raise HTTPException(404, "Not found")
    c.execute("INSERT INTO product_images(product_id,url) VALUES(%s,%s)", (pid, save_file(photo)))
    return {"ok": True}

@app.post("/api/admin/stores/{sid}/logo")
def logo(sid: int, photo: UploadFile = File(), c=Db, _=user("admin")):
    c.execute("UPDATE stores SET logo=%s WHERE id=%s", (save_file(photo), sid))
    return {"ok": True}

@app.get("/api/stores")
def public_stores(c=Db):
    return c.execute("""SELECT s.id, s.name, s.logo, s.cover, s.description, count(p.id) AS products
        FROM stores s LEFT JOIN products p ON p.store_id=s.id AND p.status='approved'
        WHERE s.active GROUP BY s.id ORDER BY s.id DESC""").fetchall()

class StoreEdit(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    description: str = Field(default="", max_length=300)

@app.post("/api/admin/stores/{sid}/edit")
def edit_store(sid: int, d: StoreEdit, c=Db, _=user("admin")):
    c.execute("UPDATE stores SET name=%s, description=%s WHERE id=%s", (d.name, d.description, sid))
    return {"ok": True}

@app.post("/api/admin/stores/{sid}/cover")
def cover(sid: int, photo: UploadFile = File(), c=Db, _=user("admin")):
    c.execute("UPDATE stores SET cover=%s WHERE id=%s", (save_file(photo), sid))
    return {"ok": True}

@app.post("/api/products/{pid}/sale")
def set_sale(pid: int, d: Value, c=Db, u=user("admin|merchant")):
    # 0 removes the discount
    done = c.execute("UPDATE products SET sale=NULLIF(%s,0) WHERE id=%s AND (%s OR store_id=%s) AND %s<price",
                     (d.value, pid, u["role"] == "admin", u["store_id"], d.value))
    if not done.rowcount:
        raise HTTPException(409, "Bad discount")
    return {"ok": True}

@app.post("/api/admin/stores/{sid}/products", status_code=201)
def admin_add(sid: int, p: ProductIn, c=Db, _=user("admin")):
    if not one(c, "SELECT 1 FROM stores WHERE id=%s", sid):
        raise HTTPException(404, "Not found")
    return {"id": add_product(c, sid, p, status="approved")}

@app.post("/api/admin/products/{pid}/image")
def admin_image(pid: int, photo: UploadFile = File(), c=Db, _=user("admin")):
    c.execute("UPDATE products SET image=%s WHERE id=%s", (save_file(photo), pid))
    return {"ok": True}
