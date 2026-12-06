from backend.app.core.security import create_access_token, hash_password
from backend.app.models.user import User


def test_viewer_cannot_upload_or_administer(client, register_user, test_db):
    login = register_user()
    token = login["access_token"]
    with test_db() as db:
        user = db.query(User).filter(User.email == "analyst@example.com").first()
        user.role = "Viewer"
        db.commit()

    response = client.post(
        "/api/v1/datasets/inspect",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("flows.csv", b"duration,bytes\n1,20\n", "text/csv")},
    )
    assert response.status_code == 403
    admin_page = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert admin_page.status_code == 403


def test_admin_can_access_user_management(client, test_db):
    with test_db() as db:
        admin = User(
            email="admin@example.com",
            full_name="Administrator",
            hashed_password=hash_password("StrongPassword!123"),
            role="Admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()
        admin_id = admin.id
    token = create_access_token(str(admin_id))
    response = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json()["total"] == 1
