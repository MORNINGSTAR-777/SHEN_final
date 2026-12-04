"""SHEN Central Management API and WebSocket Server (FastAPI).

Provides unified REST APIs and real-time WebSockets for:
- Multi-cloud tenant monitoring & 2D architecture telemetry (AWS, Azure, GCP)
- Autonomous simulation lifecycle controls (start, pause, resume, stop, reset, speed)
- Real-time Threat Alerts & Event Ingestion Pipeline
- Neural Network Model Status, Metrics, and Explainability
- Cybersecurity Research Datasets Ingestion & Reports (ToN-IoT, CSE-CIC-IDS2018, UNSW-NB15)
- Cross-Cloud Correlated Incidents
- Real Privacy-Preserving Federated Learning (Flower & FedAvg)
- Adaptive Kubernetes NetworkPolicy Quarantines & Administrator Approval Workflow
- Grounded AI Chatbot Engine
- WebSocket Real-Time Stream (/ws/simulation)
"""
from __future__ import annotations
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional
from fastapi import FastAPI, HTTPException, Query, BackgroundTasks, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

from database.db import (
    init_db,
    get_all_tenants,
    get_events,
    get_alerts,
    get_alert_by_id,
    get_incidents,
    get_incident_by_id,
    get_response_actions,
    get_federated_rounds,
    get_stats,
    get_analytics_data,
    update_response_action,
    get_technique_mappings,
    get_threat_intel_overview,
    get_incident_investigation_detail,
)
from intelligence.mitre_catalogue import MITRE_ATTACK_CATALOGUE, get_catalogue_summary, get_technique_by_id
from intelligence.attack_graph import attack_graph_engine
from monitoring.collector import process_event_pipeline, get_active_model
from security.enforcement import EnforcementManager
from simulation.orchestrator import orchestrator
from simulation.state_manager import state_manager
from simulation.websocket_manager import ws_manager
from simulation.timeline import timeline
from simulation.schemas import SimulationStartRequest, SimulationSpeedRequest
from datasets.config import DATASET_CONFIGS
from datasets.dataset_report import generate_all_datasets_report
from intelligence.chatbot import answer_query

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    attack_graph_engine.rebuild_from_database()
    yield

app = FastAPI(
    title="SHEN - Secure Hybrid Environment Network API",
    description="Privacy-Preserving Federated Learning for Multi-Cloud Kubernetes Threat Detection",
    version="2.0.0",
    lifespan=lifespan,
)

# CORS configuration for development and production
allowed_origins_env = os.getenv("ALLOWED_ORIGINS", "")
frontend_url_env = os.getenv("FRONTEND_URL", "")
cors_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
]
for raw_origin in [*allowed_origins_env.split(","), frontend_url_env]:
    cleaned = raw_origin.strip().rstrip("/")
    if cleaned and cleaned not in cors_origins:
        cors_origins.append(cleaned)

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

enforcement_mgr = EnforcementManager(simulate_kubectl=True)


# --- Models ---
class ActionDecisionRequest(BaseModel):
    user: str = "security-admin@shen.cloud"
    comment: Optional[str] = None


class ChatRequest(BaseModel):
    query: str


# --- System Health & Telemetry ---
@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": "SHEN Security Plane",
        "tagline": "One Intelligence. Multiple Clouds. Unified Defence.",
    }


@app.get("/api/stats")
def stats() -> dict[str, Any]:
    """Retrieve system-wide summary metrics for dashboard."""
    return get_stats()


@app.get("/api/tenants")
def list_tenants() -> list[dict[str, Any]]:
    """List all registered multi-cloud simulated tenants with live sensor states."""
    return get_all_tenants()


# --- WebSocket Real-Time Channel ---
@app.websocket("/ws/simulation")
async def websocket_simulation(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        # Send initial state snapshot on connect
        await websocket.send_text(json.dumps({
            "event_type": "initial_state",
            "data": {
                "state": state_manager.get_state(),
                "stats": get_stats(),
                "timeline": timeline.get_all()[:20],
            }
        }))
        while True:
            # Keep socket alive and accept ping/pong or client commands
            data = await websocket.receive_text()
            try:
                msg = json.loads(data)
                if msg.get("action") == "ping":
                    await websocket.send_text(json.dumps({"event_type": "pong"}))
            except Exception:
                pass
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)


# --- Simulation Lifecycle Endpoints ---
@app.post("/api/simulation/start")
async def start_simulation(req: SimulationStartRequest) -> dict[str, Any]:
    state = await orchestrator.start(
        mode=req.mode,
        speed=req.speed,
        max_events=req.max_events,
        federated_interval=req.federated_interval,
    )
    return state


@app.post("/api/simulation/pause")
async def pause_simulation() -> dict[str, Any]:
    return await orchestrator.pause()


@app.post("/api/simulation/resume")
async def resume_simulation() -> dict[str, Any]:
    return await orchestrator.resume()


@app.post("/api/simulation/stop")
async def stop_simulation() -> dict[str, Any]:
    return await orchestrator.stop()


@app.post("/api/simulation/reset")
async def reset_simulation() -> dict[str, Any]:
    return await orchestrator.reset()


@app.post("/api/simulation/speed")
async def set_simulation_speed(req: SimulationSpeedRequest) -> dict[str, Any]:
    return await orchestrator.set_speed(req.speed)


@app.get("/api/simulation/status")
def simulation_status() -> dict[str, Any]:
    state = state_manager.get_state()
    state["stats"] = get_stats()
    return state


@app.get("/api/simulation/timeline")
def simulation_timeline() -> list[dict[str, Any]]:
    return timeline.get_all()


@app.get("/api/simulation/report")
def simulation_report() -> dict[str, Any]:
    return orchestrator.generate_report()


@app.get("/api/simulation/events")
def simulation_events(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    return get_events(limit=limit, tenant_id=tenant_id)


# --- Detection & Model Endpoints ---
@app.get("/api/detection/metrics")
def detection_metrics() -> dict[str, Any]:
    analytics = get_analytics_data()
    return {
        "confusion_matrix": analytics["confusion_matrix"],
        "activity": analytics.get("activity", analytics.get("tenants_activity", [])),
    }


@app.get("/api/detection/model-status")
def detection_model_status() -> dict[str, Any]:
    model, model_name = get_active_model()
    return {
        "model_name": model_name,
        "is_loaded": model is not None,
        "architecture": "ThreatMLP (8 -> 64 -> 32 -> 2)",
        "features_count": 8,
        "classes": ["Normal", "Suspicious"],
        "activation": "ReLU + Dropout(0.2)",
    }


@app.get("/api/detection/recent")
def recent_detections(limit: int = 25) -> list[dict[str, Any]]:
    return get_alerts(limit=limit)


@app.get("/api/detection/datasets")
def detection_datasets() -> dict[str, Any]:
    return generate_all_datasets_report()


# --- Cross-Cloud Intelligence Endpoints ---
@app.get("/api/intelligence/incidents")
def list_incidents(limit: int = 20) -> list[dict[str, Any]]:
    return get_incidents(limit=limit)


@app.get("/api/intelligence/incidents/{incident_id}")
def get_incident(incident_id: int) -> dict[str, Any]:
    inc = get_incident_by_id(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


# --- Federated Learning Endpoints ---
@app.get("/api/federated/status")
def federated_status() -> dict[str, Any]:
    rounds = get_federated_rounds()
    return {
        "total_rounds": len(rounds),
        "latest_round": rounds[-1]["round_id"] if rounds else 0,
        "latest_accuracy": rounds[-1]["global_accuracy"] if rounds else 0.872,
        "latest_f1": rounds[-1]["global_f1"] if rounds else 0.882,
        "rounds_history": rounds,
        "aggregation_strategy": "Weighted FedAvg",
        "tenants_participating": ["T001", "T002", "T003"],
    }


@app.get("/api/federated/rounds")
def list_federated_rounds() -> list[dict[str, Any]]:
    return get_federated_rounds()


@app.post("/api/federated/run-round")
def trigger_federated_round(rounds: int = Query(default=1, ge=1, le=5),
                            local_epochs: int = Query(default=2, ge=1, le=5)) -> dict[str, Any]:
    from federated_learning.simulator import run_federated_simulation
    result = run_federated_simulation(rounds=rounds, local_epochs=local_epochs)
    return {
        "status": "completed",
        "result": result,
    }


# --- Adaptive Enforcement & Security Actions ---
@app.get("/api/security/actions")
def list_actions(limit: int = 50) -> list[dict[str, Any]]:
    return get_response_actions(limit=limit)


@app.get("/api/responses")
def list_responses_legacy(limit: int = 50) -> list[dict[str, Any]]:
    return get_response_actions(limit=limit)


@app.post("/api/security/actions/{action_id}/approve")
def approve_action(action_id: int, req: ActionDecisionRequest) -> dict[str, Any]:
    result = enforcement_mgr.approve_action(action_id=action_id, approved_by=req.user)
    return result


@app.post("/api/responses/{action_id}/approve")
def approve_response_legacy(action_id: int, req: ActionDecisionRequest) -> dict[str, Any]:
    return enforcement_mgr.approve_action(action_id=action_id, approved_by=req.user)


@app.post("/api/security/actions/{action_id}/reject")
def reject_action(action_id: int, req: ActionDecisionRequest) -> dict[str, Any]:
    result = enforcement_mgr.reject_action(action_id=action_id, rejected_by=req.user)
    return result


@app.post("/api/responses/{action_id}/reject")
def reject_response_legacy(action_id: int, req: ActionDecisionRequest) -> dict[str, Any]:
    return enforcement_mgr.reject_action(action_id=action_id, rejected_by=req.user)


# --- Analytics & Charts ---
@app.get("/api/analytics/charts")
def analytics_charts() -> dict[str, Any]:
    return get_analytics_data()


# --- Event Ingestion & Webhook ---
@app.post("/api/events/ingest")
def ingest_event(payload: dict[str, Any]) -> dict[str, Any]:
    return process_event_pipeline(payload)


@app.get("/api/alerts")
def list_alerts(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    return get_alerts(limit=limit, tenant_id=tenant_id)


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int) -> dict[str, Any]:
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


# --- Context-Aware AI Chatbot ---
@app.post("/api/chat")
def chat_with_shen(req: ChatRequest) -> dict[str, Any]:
    return answer_query(req.query)


# --- Phase 2.1: Threat Intelligence & Attack Graph ---
@app.get("/api/threat-intel/overview")
def threat_intel_overview() -> dict[str, Any]:
    return get_threat_intel_overview()


@app.get("/api/threat-intel/catalogue")
def threat_intel_catalogue() -> dict[str, Any]:
    summary = get_catalogue_summary()
    return {
        "summary": summary,
        "techniques": list(MITRE_ATTACK_CATALOGUE.values()),
    }


@app.get("/api/threat-intel/techniques/{technique_id}")
def threat_intel_technique(technique_id: str) -> dict[str, Any]:
    tech = get_technique_by_id(technique_id)
    if not tech:
        raise HTTPException(status_code=404, detail="Technique not found in catalogue")
    return tech


@app.get("/api/threat-intel/mappings")
def list_technique_mappings(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    return get_technique_mappings(limit=limit, tenant_id=tenant_id)


@app.get("/api/threat-intel/incidents/{incident_id}/detail")
def incident_investigation_detail(incident_id: int) -> dict[str, Any]:
    detail = get_incident_investigation_detail(incident_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Incident #{incident_id} not found")
    return detail


@app.get("/api/attack-graph")
def get_attack_graph(
    tenant: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    incident_id: Optional[int] = None,
    search: Optional[str] = None,
) -> dict[str, Any]:
    return attack_graph_engine.get_graph(
        tenant=tenant,
        severity=severity,
        category=category,
        incident_id=incident_id,
        search=search,
    )


@app.get("/api/attack-graph/incident-path/{incident_id}")
def get_attack_graph_incident_path(incident_id: int) -> dict[str, Any]:
    path = attack_graph_engine.get_attack_path(incident_id)
    if "error" in path:
        raise HTTPException(status_code=404, detail=path["error"])
    return path


# --- Serve Built Frontend SPA (Single-Platform Vercel & Production Integration) ---
_STATIC_DIR_CANDIDATES = [
    Path(__file__).resolve().parent.parent / "dist",
    Path(__file__).resolve().parent.parent / "frontend" / "react-dashboard" / "dist",
]
FRONTEND_DIST: Optional[Path] = None
for _cand in _STATIC_DIR_CANDIDATES:
    if (_cand / "index.html").exists():
        FRONTEND_DIST = _cand
        break

if FRONTEND_DIST is not None:
    # Mount assets subfolder if present
    _assets_dir = FRONTEND_DIST / "assets"
    if _assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa_frontend(full_path: str):
        # Do not intercept API or docs routes
        if full_path.startswith("api/") or full_path in ("docs", "openapi.json", "redoc", "health"):
            raise HTTPException(status_code=404, detail="API route not found")
        # Check if requesting a direct static file (favicon, icons, etc.)
        target_file = FRONTEND_DIST / full_path
        if full_path and target_file.is_file():
            return FileResponse(str(target_file))
        # Fallback to index.html for client-side routing
        return FileResponse(str(FRONTEND_DIST / "index.html"))


