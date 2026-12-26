import os, tempfile
os.environ.update(SECRET_KEY="t" * 40, DATABASE_URL=f"sqlite:///{tempfile.mkdtemp()}/t.db",
                  ADMIN_EMAIL="a@x.com", ADMIN_PASSWORD="admin-pass-123")
from fastapi.testclient import TestClient
from app.main import app, attempts

def test_approval_ownership_and_order():
    with TestClient(app) as c:
        def auth(email, password):
            attempts.clear()
            token = c.post("/auth/login", json={"email": email, "password": password}).json()["access_token"]
            return {"Authorization": f"Bearer {token}"}
        admin = auth("a@x.com", "admin-pass-123")
        for n in (1, 2):
            c.post("/admin/merchants", headers=admin, json={"email": f"m{n}@x.com", "password": "merchant-pass", "store_name": f"Store {n}"})
        m1, m2 = auth("m1@x.com", "merchant-pass"), auth("m2@x.com", "merchant-pass")
        body = {"name_ar": "جاكيت", "name_en": "Jacket", "price_piasters": 65000,
                "variants": [{"size": "L", "color": "black", "stock": 2}]}
        p = c.post("/merchant/products", headers=m1, json=body).json()
        assert c.get("/products").json() == []
        assert c.put(f"/merchant/products/{p['id']}", headers=m2, json=body).status_code == 404
        assert c.patch(f"/admin/products/{p['id']}?status=approved", headers=m1).status_code == 403
        c.patch(f"/admin/products/{p['id']}?status=approved", headers=admin)
        order = {"name": "Test User", "phone": "01012345678", "address": "Test street, El Mahalla",
                 "items": [{"variant_id": p["variants"][0]["id"], "quantity": 2, "unit_piasters": 1}]}
        assert c.post("/orders", json=order).json()["total_piasters"] == 135000
        assert c.post("/orders", json=order).status_code == 409
        assert c.get("/merchant/order-items", headers=m2).json() == []
