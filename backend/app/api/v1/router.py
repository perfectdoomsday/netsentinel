from fastapi import APIRouter

from backend.app.api.v1 import admin, auth, dashboard, datasets, detections, models, pcap

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(dashboard.router)
api_router.include_router(datasets.router)
api_router.include_router(models.router)
api_router.include_router(detections.router)
api_router.include_router(admin.router)

api_router.include_router(pcap.router)
