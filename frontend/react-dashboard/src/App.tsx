import React, { useState, useEffect, useRef, useMemo } from "react";
import {
  LineChart,
  Line,
  BarChart,
  Bar,
  AreaChart,
  Area,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
  Legend,
} from "recharts";
import ShenMark from "./ShenMark";
import ThreatIntelligenceView from "./components/ThreatIntelligenceView";
import AttackGraphView from "./components/AttackGraphView";
import "./style.css";

// Use VITE_API_BASE_URL in production (Vercel -> Render) and relative path via Vite proxy in local dev
const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").trim().replace(/\/+$/, "");

// Use VITE_WS_BASE_URL in production (wss://.../ws/simulation), derive from API_BASE if provided,
// or fall back to same-origin /ws/simulation for local Vite dev proxy.
const WS_BASE = (() => {
  const configuredWs = (import.meta.env.VITE_WS_BASE_URL || import.meta.env.VITE_WS_URL || "").trim();
  if (configuredWs) {
    if (typeof window !== "undefined" && window.location.protocol === "https:" && configuredWs.startsWith("ws://")) {
      return `wss://${configuredWs.slice("ws://".length)}`;
    }
    return configuredWs;
  }
  if (API_BASE) {
    const wsOrigin = API_BASE.replace(/^https:\/\//i, "wss://").replace(/^http:\/\//i, "ws://");
    return `${wsOrigin}/ws/simulation`;
  }
  if (typeof window === "undefined") return "";
  return `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/ws/simulation`;
})();
  
const TENANT_COLORS: Record<string, string> = {
  T001: "var(--color-gold)",
  T002: "var(--color-purple)",
  T003: "var(--color-purple)",
};

// --- Types ---
interface Tenant {
  tenant_id: string;
  tenant_name: string;
  namespace: string;
  cloud_profile: string;
  status: string;
  requests_processed: number;
  normal_events: number;
  suspicious_events: number;
  last_event_at: string | null;
  sensor_status: string;
  detection_status: string;
}

interface Alert {
  alert_id: number;
  tenant_id: string;
  event_type: string;
  risk_score: number;
  severity: string;
  ml_confidence: number;
  context_risk: number;
  status: string;
  created_at: string;
  details?: {
    rule?: string;
    namespace?: string;
    correlated?: boolean;
    sanitized_signature?: string;
    features?: number[];
    model_name?: string;
    explanation?: {
      summary?: string;
      top_factors?: Array<{
        feature: string;
        friendly_name: string;
        value: number;
        contribution_pct: number;
      }>;
      attributions?: Record<string, number>;
    };
  };
}

interface Incident {
  incident_id: number;
  title: string;
  description: string;
  signature: string;
  severity: string;
  risk_score: number;
  status: string;
  tenant_ids: string[];
  event_ids: number[];
  created_at: string;
}

interface ResponseAction {
  action_id: number;
  alert_id: number;
  tenant_id: string;
  action: string;
  status: string;
  approved_by?: string;
  policy_yaml?: string;
  created_at: string;
}

interface FedRound {
  round_id: number;
  participating_clients: number;
  global_loss: number;
  global_accuracy: number;
  global_f1: number;
  notes?: string;
}

interface SystemStats {
  total_events: number;
  suspicious_events: number;
  total_alerts: number;
  high_risk_alerts: number;
  total_incidents: number;
  quarantined_count: number;
  pending_approvals: number;
  latest_round: number;
  current_risk_level: string;
  avg_risk_score: number;
  tenants: Tenant[];
}

interface SimulationState {
  session_id: string | null;
  mode: string;
  status: string;
  speed: number;
  total_events: number;
  normal_events: number;
  suspicious_events: number;
  incidents_count: number;
}

interface ChatMessage {
  sender: "user" | "shen";
  text: string;
  time: string;
}

const FEATURE_NAMES = [
  "Event Type Code",
  "Process Category",
  "Falco Priority",
  "Privilege Indicator",
  "Network Indicator",
  "Event Frequency",
  "Hour of Day",
  "File Access Indicator",
];

type FlowIconType = "tenant" | "sensor" | "features" | "neural" | "intelligence" | "policy" | "federated";

const PIPELINE_STAGES: Array<{ id: string; icon: FlowIconType; name: string; sub: string }> = [
  { id: "tenant_event", icon: "tenant", name: "CLOUD TENANTS", sub: "AWS · Azure · GCP" },
  { id: "falco_sensor", icon: "sensor", name: "FALCO SENSOR", sub: "eBPF Runtime Probe" },
  { id: "feature_extraction", icon: "features", name: "8-FEATURE VECTOR", sub: "Canonical Schema" },
  { id: "neural_detection", icon: "neural", name: "THREATMLP", sub: "Neural Net (8→64→32→2)" },
  { id: "cross_cloud_intelligence", icon: "intelligence", name: "CROSS-CLOUD INTEL", sub: "300s Window & MITRE" },
  { id: "risk_enforcement", icon: "policy", name: "RISK & POLICY", sub: "0.5M + 0.3S + 0.2C" },
  { id: "federated_learning", icon: "federated", name: "FEDERATED AVG", sub: "Weighted FedAvg" },
];

const ARCHITECTURE_TOUR_STEPS = [
  {
    title: "Cloud tenants",
    description: "AWS (T001), Azure (T002), and GCP (T003) generate runtime events independently, keeping each tenant's raw telemetry local.",
  },
  {
    title: "Falco collector & ingestion",
    description: "Falco eBPF probe payloads and simulation events enter via /api/events/ingest and are normalized by monitoring/collector.py.",
  },
  {
    title: "Canonical 8-feature vector",
    description: "Events are mapped into the fixed float32 8-feature schema aligned with ToN-IoT, CSE-CIC-IDS2018, and UNSW-NB15.",
  },
  {
    title: "ThreatMLP & explainability",
    description: "ThreatNeuralNet / ThreatMLP (8 → 64 → 32 → 2, ReLU, Dropout 0.2, Adam) classifies Normal vs. Suspicious with feature attribution.",
  },
  {
    title: "Weighted FedAvg",
    description: "FederatedCoordinator aggregates tenant model weights only (W = Σ (n_k / N) W_k) without pooling raw tenant logs.",
  },
  {
    title: "Cross-cloud intel, MITRE & risk",
    description: "Correlates sanitized signatures in a 300s sliding window, maps MITRE ATT&CK techniques, updates the Attack Graph, and scores R = 0.5M + 0.3S + 0.2C.",
  },
  {
    title: "Admin approval & Calico policy",
    description: "Proposes Calico NetworkPolicy isolation YAML gated by administrator Approve / Reject review in the SOC dashboard.",
  },
];

function FlowIcon({ type }: { type: FlowIconType }) {
  let graphic: React.ReactNode;

  switch (type) {
    case "tenant":
      graphic = (
        <>
          <path d="m24 7 15 8.5v17L24 41l-15-8.5v-17z" />
          <path d="m9 15.5 15 9 15-9M24 24.5V41M16 11.5l15 9" />
        </>
      );
      break;
    case "sensor":
      graphic = (
        <>
          <path d="M12 32a17 17 0 0 1 24-15" />
          <path d="M16 32a12 12 0 0 1 16-10" />
          <path d="M24 32 36 14M18 37h20M25 32l-4 5" />
          <circle className="flow-icon-dot" cx="24" cy="32" r="2" />
        </>
      );
      break;
    case "features":
      graphic = (
        <>
          <rect x="13" y="13" width="22" height="22" rx="4" />
          <path d="M18 8v5m6-5v5m6-5v5m-12 22v5m6-5v5m6-5v5M8 18h5m-5 6h5m-5 6h5m22-12h5m-5 6h5m-5 6h5" />
          <path d="M17 25h4l2-5 3 10 2-5h3" />
        </>
      );
      break;
    case "neural":
      graphic = (
        <>
          <path d="m12 13 12 11m12-11L24 24m-12 11 12-11m12 11L24 24" />
          <path d="M12 13h24M12 35h24" />
          <circle cx="12" cy="13" r="3" />
          <circle cx="36" cy="13" r="3" />
          <circle cx="12" cy="35" r="3" />
          <circle cx="36" cy="35" r="3" />
          <circle className="flow-icon-dot" cx="24" cy="24" r="4" />
        </>
      );
      break;
    case "intelligence":
      graphic = (
        <>
          <path d="M24 24 11 12m13 12 14-12M24 24l-13 13m13-13 14 13" />
          <circle cx="11" cy="12" r="4" />
          <circle cx="38" cy="12" r="4" />
          <circle cx="11" cy="37" r="4" />
          <circle cx="38" cy="37" r="4" />
          <path className="flow-icon-center" d="m24 15 8 4.5v9L24 33l-8-4.5v-9z" />
          <circle className="flow-icon-dot" cx="24" cy="24" r="2" />
        </>
      );
      break;
    case "policy":
      graphic = (
        <>
          <path d="M24 7 37 12v11c0 8.5-5.5 14.5-13 18-7.5-3.5-13-9.5-13-18V12z" />
          <path d="m18 24 4 4 8-8" />
        </>
      );
      break;
    case "federated":
      graphic = (
        <>
          <circle cx="24" cy="24" r="15" />
          <ellipse cx="24" cy="24" rx="7" ry="15" />
          <path d="M10 18h28M9 24h30M10 30h28" />
        </>
      );
      break;
  }

  return <svg className="flow-icon-svg" viewBox="0 0 48 48" aria-hidden="true">{graphic}</svg>;
}

function PacketTrack({ d, delay = 0, reverse = false }: { d: string; delay?: number; reverse?: boolean }) {
  return (
    <path
      className={`svg-packet-track${reverse ? " reverse" : ""}`}
      d={d}
      style={{ animationDelay: `${delay}s` }}
    />
  );
}

export default function App() {
  // Navigation & Connection State
  const [activeSection, setActiveSection] = useState("overview");

  // Backend Data State
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [responses, setResponses] = useState<ResponseAction[]>([]);
  const [rounds, setRounds] = useState<FedRound[]>([]);
  const [eventsList, setEventsList] = useState<any[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<any | null>(null);
  const [liveIntelTrigger, setLiveIntelTrigger] = useState<number>(0);

  const handleSelectEventById = async (eventId: number) => {
    const elem = document.getElementById("ai-detection");
    if (elem) elem.scrollIntoView({ behavior: "smooth" });
    setActiveSection("ai-detection");
    const foundAlert = alerts.find(
      (a) => a.alert_id === eventId || (a.details as any)?.event_id === eventId
    );
    if (foundAlert) {
      setSelectedEvent(foundAlert);
    } else {
      try {
        const res = await fetch(`${API_BASE}/api/simulation/events?limit=100`);
        if (res.ok) {
          const evs = await res.json();
          const match = evs.find((e: any) => e.event_id === eventId);
          if (match) {
            setSelectedEvent({
              alert_id: match.event_id,
              tenant_id: match.tenant_id,
              event_type: match.event_type,
              risk_score: match.is_suspicious ? 85 : 15,
              severity: match.priority,
              ml_confidence: match.confidence,
              context_risk: 50,
              status: "open",
              created_at: match.timestamp,
              details: {
                rule: match.rule,
                features: [],
                model_name: "ThreatNeuralNet",
                explanation: { summary: `Observed ${match.rule} on tenant ${match.tenant_id}.` },
              },
            });
          }
        }
      } catch (err) {
        console.error("Failed to fetch event detail", err);
      }
    }
  };

  // Simulation Controls State
  const [simState, setSimState] = useState<SimulationState>({
    session_id: null,
    mode: "attack_simulation",
    status: "idle",
    speed: 1.0,
    total_events: 0,
    normal_events: 0,
    suspicious_events: 0,
    incidents_count: 0,
  });
  const [simMode, setSimMode] = useState<"normal_operations" | "attack_simulation">("attack_simulation");
  const [simSpeed, setSimSpeed] = useState<number>(1.0);
  const [activeStage, setActiveStage] = useState<string>("idle");

  // Filter state for live log
  const [searchQuery, setSearchQuery] = useState("");
  const [tenantFilter, setTenantFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [classFilter, setClassFilter] = useState("all");

  // Chatbot State
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState("");
  const [chatLoading, setChatLoading] = useState(false);
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([
    {
      sender: "shen",
      text: "Greetings. I am the SHEN Security Intelligence Assistant. I am monitoring simulated workloads across AWS (T001), Azure (T002), and GCP (T003). Ask me about threats, explain detections, or review federated learning rounds.",
      time: new Date().toLocaleTimeString(),
    },
  ]);

  // Architecture Diagram State
  const [archZoomed, setArchZoomed] = useState(false);
  const [architectureTourStep, setArchitectureTourStep] = useState<number | null>(null);

  // Policy Modal
  const [selectedPolicyYaml, setSelectedPolicyYaml] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  // WebSocket Ref & connection state
  const wsRef = useRef<WebSocket | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const stageTimersRef = useRef<number[]>([]);

  const clearStageTimers = () => {
    stageTimersRef.current.forEach((id) => window.clearTimeout(id));
    stageTimersRef.current = [];
  };

  const runStageSequence = (stages: string[], stepMs = 190) => {
    clearStageTimers();
    stages.forEach((stage, idx) => {
      if (idx === 0) {
        setActiveStage(stage);
      } else {
        const timerId = window.setTimeout(() => {
          setActiveStage(stage);
        }, idx * stepMs);
        stageTimersRef.current.push(timerId);
      }
    });
  };

  useEffect(() => {
    if (
      window.matchMedia("(prefers-reduced-motion: reduce)").matches ||
      !("IntersectionObserver" in window)
    ) {
      return;
    }

    const sections = document.querySelectorAll<HTMLElement>(
      ".shen-app > .kpi-section, .shen-app > .section-container",
    );
    const observer = new IntersectionObserver(
      (entries, currentObserver) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            currentObserver.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 },
    );

    sections.forEach((section) => {
      section.classList.add("scroll-reveal");
      observer.observe(section);
    });

    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (architectureTourStep === null) return;

    const timer = window.setTimeout(() => {
      setArchitectureTourStep((step) =>
        step !== null && step < ARCHITECTURE_TOUR_STEPS.length - 1 ? step + 1 : null,
      );
    }, 3000);

    return () => window.clearTimeout(timer);
  }, [architectureTourStep]);

  // Fetch initial REST data
  const loadInitialData = async () => {
    try {
      const [statsRes, tenantsRes, alertsRes, incRes, respRes, roundsRes, eventsRes] = await Promise.all([
        fetch(`${API_BASE}/api/stats`).then((r) => r.json()).catch(() => null),
        fetch(`${API_BASE}/api/tenants`).then((r) => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/alerts?limit=50`).then((r) => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/intelligence/incidents`).then((r) => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/security/actions?limit=25`).then((r) => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/federated/rounds`).then((r) => r.json()).catch(() => []),
        fetch(`${API_BASE}/api/simulation/events?limit=30`).then((r) => r.json()).catch(() => []),
      ]);

      if (statsRes) setStats(statsRes);
      if (Array.isArray(tenantsRes)) setTenants(tenantsRes);
      if (Array.isArray(alertsRes)) {
        setAlerts(alertsRes);
        if (alertsRes.length === 0) {
          setSelectedEvent(null);
        } else if (!selectedEvent) {
          setSelectedEvent(alertsRes[0]);
        }
      }
      if (Array.isArray(incRes)) setIncidents(incRes);
      if (Array.isArray(respRes)) setResponses(respRes);
      if (Array.isArray(roundsRes)) setRounds(roundsRes);
      if (Array.isArray(eventsRes)) setEventsList(eventsRes);
    } catch (e) {
      console.error("Failed to load initial REST telemetry", e);
    }
  };

  useEffect(() => {
    loadInitialData();
  }, []);

  // Setup WebSocket connection with duplicate-connection guard & graceful reconnect
  useEffect(() => {
    if (!WS_BASE) return;

    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let disposed = false;

    const connectWS = () => {
      if (disposed) return;
      if (
        wsRef.current &&
        (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)
      ) {
        return;
      }
      try {
        ws = new WebSocket(WS_BASE);
      } catch (err) {
        console.error("WebSocket initialization failed", err);
        reconnectTimer = window.setTimeout(connectWS, 3000);
        return;
      }
      wsRef.current = ws;

      ws.onopen = () => {
        if (!disposed) setWsConnected(true);
      };

      ws.onerror = () => {
        if (!disposed) setWsConnected(false);
      };

      ws.onclose = () => {
        if (disposed) return;
        setWsConnected(false);
        if (wsRef.current === ws) {
          wsRef.current = null;
        }
        reconnectTimer = window.setTimeout(connectWS, 3000);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          handleWebSocketMessage(msg);
        } catch (err) {
          console.error("WebSocket message parse error", err);
        }
      };
    };

    connectWS();

    return () => {
      disposed = true;
      setWsConnected(false);
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      if (ws) {
        ws.close();
        if (wsRef.current === ws) {
          wsRef.current = null;
        }
      }
    };
  }, []);

  // Poll REST telemetry & animate flow stages when simulation is running without WebSocket
  useEffect(() => {
    if (wsConnected || simState.status !== "running") return;

    let stageIdx = 0;
    const stageOrder = PIPELINE_STAGES.slice(0, 6).map((s) => s.id);
    const stageTimer = window.setInterval(() => {
      setActiveStage(stageOrder[stageIdx % stageOrder.length]);
      stageIdx += 1;
    }, Math.max(180, Math.round(320 / Math.max(0.25, simSpeed))));

    const pollTimer = window.setInterval(async () => {
      try {
        const statusRes = await fetch(`${API_BASE}/api/simulation/status`);
        if (statusRes.ok) {
          const statusData = await statusRes.json();
          setSimState((prev) => ({ ...prev, ...statusData }));
          if (statusData.stats) setStats(statusData.stats);
        }
      } catch {
        // Ignore transient polling errors
      }
      loadInitialData();
    }, 2000);

    return () => {
      window.clearInterval(stageTimer);
      window.clearInterval(pollTimer);
    };
  }, [wsConnected, simState.status, simSpeed]);

  const handleWebSocketMessage = (msg: { event_type: string; data: any }) => {
    const { event_type, data } = msg;

    if (event_type === "initial_state") {
      if (data.state) setSimState(data.state);
      if (data.stats) setStats(data.stats);
    } else if (event_type === "simulation_started") {
      setSimState((prev) => ({
        ...prev,
        session_id: data.session_id,
        status: "running",
        mode: data.mode,
        speed: data.speed,
        total_events: 0,
        normal_events: 0,
        suspicious_events: 0,
      }));
      setActiveStage("tenant_event");
    } else if (event_type === "cloud_request_generated") {
      const stepMs = Math.max(90, Math.round(180 / Math.max(0.25, simSpeed)));
      runStageSequence(["tenant_event", "falco_sensor", "feature_extraction"], stepMs);
    } else if (event_type === "detection_completed") {
      const stepMs = Math.max(90, Math.round(180 / Math.max(0.25, simSpeed)));
      runStageSequence(["neural_detection", "cross_cloud_intelligence", "risk_enforcement"], stepMs);
      const { result, tenant_state, stats: updatedStats } = data;

      if (updatedStats) setStats(updatedStats);

      // Update tenant
      if (tenant_state && tenant_state.tenant_id) {
        setTenants((prev) =>
          prev.map((t) => (t.tenant_id === tenant_state.tenant_id ? { ...t, ...tenant_state } : t))
        );
      }

      // Prepend to alerts if generated
      if (result.alert_id) {
        const newAlert: Alert = {
          alert_id: result.alert_id,
          tenant_id: result.tenant_id,
          event_type: result.event_type,
          risk_score: result.risk_score,
          severity: result.risk_level,
          ml_confidence: result.ml_confidence,
          context_risk: result.incident_info ? 85.0 : 45.0,
          status: "open",
          created_at: new Date().toLocaleTimeString(),
          details: {
            rule: result.rule,
            features: result.features,
            model_name: result.model_name,
            explanation: result.explanation,
            correlated: result.cross_tenant_correlated,
          },
        };
        setAlerts((prev) => [newAlert, ...prev.slice(0, 49)]);
        setSelectedEvent(newAlert);
      }

      // Add to event list
      setEventsList((prev) => [result, ...prev.slice(0, 49)]);
      setLiveIntelTrigger((prev) => prev + 1);

      setSimState((prev) => ({
        ...prev,
        total_events: prev.total_events + 1,
        normal_events: result.is_suspicious ? prev.normal_events : prev.normal_events + 1,
        suspicious_events: result.is_suspicious ? prev.suspicious_events + 1 : prev.suspicious_events,
      }));
    } else if (
      event_type === "threat_intelligence_updated" ||
      event_type === "attack_graph_updated" ||
      event_type === "incident_investigation_updated"
    ) {
      setLiveIntelTrigger((prev) => prev + 1);
    } else if (event_type === "incident_created") {
      setActiveStage("cross_cloud_intelligence");
      if (data.incident) {
        setIncidents((prev) => [data.incident, ...prev.slice(0, 19)]);
      }
      setSimState((prev) => ({ ...prev, incidents_count: data.incidents_count || prev.incidents_count + 1 }));
    } else if (event_type === "federated_round_started") {
      clearStageTimers();
      setActiveStage("federated_learning");
    } else if (event_type === "federated_round_completed") {
      clearStageTimers();
      setActiveStage("idle");
      const newRound: FedRound = {
        round_id: data.round_id,
        participating_clients: 3,
        global_loss: data.loss,
        global_accuracy: data.accuracy,
        global_f1: data.f1,
      };
      setRounds((prev) => [...prev, newRound]);
    } else if (event_type === "simulation_paused") {
      clearStageTimers();
      setSimState((prev) => ({ ...prev, status: "paused" }));
    } else if (event_type === "simulation_resumed") {
      setSimState((prev) => ({ ...prev, status: "running" }));
    } else if (event_type === "simulation_completed") {
      clearStageTimers();
      setSimState((prev) => ({ ...prev, status: "completed" }));
      setActiveStage("idle");
      setLiveIntelTrigger((prev) => prev + 1);
      loadInitialData();
    } else if (event_type === "simulation_reset") {
      clearStageTimers();
      setSimState({
        session_id: null,
        mode: "attack_simulation",
        status: "idle",
        speed: 1.0,
        total_events: 0,
        normal_events: 0,
        suspicious_events: 0,
        incidents_count: 0,
      });
      setActiveStage("idle");
      setSelectedEvent(null);
      setLiveIntelTrigger((prev) => prev + 1);
      loadInitialData();
    }
  };

  // Simulation Controls Actions
  const syncSimResponse = async (res: Response, refreshTelemetry = false) => {
    if (res.ok) {
      const nextState = await res.json();
      setSimState((prev) => ({ ...prev, ...nextState }));
    }
    if (refreshTelemetry) {
      await loadInitialData();
    }
  };

  const handleStartSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: simMode, speed: simSpeed, max_events: 40 }),
      });
      await syncSimResponse(res, !wsConnected);
    } catch (e) {
      console.error(e);
    }
  };

  const handlePauseSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/pause`, { method: "POST" });
      await syncSimResponse(res);
    } catch (e) {
      console.error(e);
    }
  };

  const handleResumeSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/resume`, { method: "POST" });
      await syncSimResponse(res);
    } catch (e) {
      console.error(e);
    }
  };

  const handleStopSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/stop`, { method: "POST" });
      await syncSimResponse(res, !wsConnected);
    } catch (e) {
      console.error(e);
    }
  };

  const handleResetSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/reset`, { method: "POST" });
      setSelectedEvent(null);
      setActiveStage("idle");
      setLiveIntelTrigger((prev) => prev + 1);
      await syncSimResponse(res, true);
    } catch (e) {
      console.error(e);
    }
  };

  const handleSpeedChange = async (speed: number) => {
    setSimSpeed(speed);
    try {
      const res = await fetch(`${API_BASE}/api/simulation/speed`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ speed }),
      });
      await syncSimResponse(res);
    } catch (e) {
      console.error(e);
    }
  };

  // Response approval
  const handleApproveAction = async (actionId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/security/actions/${actionId}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: "ciso-admin@shen.cloud" }),
      }).then((r) => r.json());
      setActionMessage(`Authorized Action #${actionId}: ${res.status}`);
      setTimeout(() => setActionMessage(null), 4000);
      loadInitialData();
    } catch (e) {
      console.error(e);
    }
  };

  const handleRejectAction = async (actionId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/security/actions/${actionId}/reject`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: "ciso-admin@shen.cloud" }),
      }).then((r) => r.json());
      setActionMessage(`Rejected Action #${actionId}`);
      setTimeout(() => setActionMessage(null), 4000);
      loadInitialData();
    } catch (e) {
      console.error(e);
    }
  };

  // Chatbot submission
  const handleSendChat = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!chatInput.trim() || chatLoading) return;

    const userQuery = chatInput.trim();
    setChatInput("");
    setChatMessages((prev) => [...prev, { sender: "user", text: userQuery, time: new Date().toLocaleTimeString() }]);
    setChatLoading(true);

    try {
      const res = await fetch(`${API_BASE}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: userQuery }),
      }).then((r) => r.json());

      setChatMessages((prev) => [
        ...prev,
        { sender: "shen", text: res.answer, time: new Date().toLocaleTimeString() },
      ]);
    } catch (err) {
      setChatMessages((prev) => [
        ...prev,
        {
          sender: "shen",
          text: "Error communicating with SHEN AI backend. Please verify that the FastAPI backend is running.",
          time: new Date().toLocaleTimeString(),
        },
      ]);
    } finally {
      setChatLoading(false);
    }
  };

  // Filtered live events
  const filteredEvents = useMemo(() => {
    return alerts.filter((a) => {
      const matchSearch =
        searchQuery === "" ||
        a.event_type.toLowerCase().includes(searchQuery.toLowerCase()) ||
        (a.details?.rule && a.details.rule.toLowerCase().includes(searchQuery.toLowerCase())) ||
        a.tenant_id.toLowerCase().includes(searchQuery.toLowerCase());
      const matchTenant = tenantFilter === "all" || a.tenant_id.toLowerCase() === tenantFilter.toLowerCase();
      const matchSeverity = severityFilter === "all" || a.severity.toLowerCase() === severityFilter.toLowerCase();
      const matchClass =
        classFilter === "all" ||
        (classFilter === "suspicious" && a.risk_score >= 30) ||
        (classFilter === "normal" && a.risk_score < 30);
      return matchSearch && matchTenant && matchSeverity && matchClass;
    });
  }, [alerts, searchQuery, tenantFilter, severityFilter, classFilter]);

  // Analytics Chart Data Preparation
  const cloudActivityData = useMemo(() => {
    const tMap: Record<string, { name: string; AWS: number; Azure: number; GCP: number }> = {
      T001: { name: "AWS", AWS: 0, Azure: 0, GCP: 0 },
      T002: { name: "Azure", AWS: 0, Azure: 0, GCP: 0 },
      T003: { name: "GCP", AWS: 0, Azure: 0, GCP: 0 },
    };
    tenants.forEach((t) => {
      if (t.tenant_id === "T001") tMap["T001"].AWS = t.requests_processed;
      if (t.tenant_id === "T002") tMap["T002"].Azure = t.requests_processed;
      if (t.tenant_id === "T003") tMap["T003"].GCP = t.requests_processed;
    });
    return [
      { tenant_id: "T001", name: "AWS (T001)", requests: tMap["T001"].AWS },
      { tenant_id: "T002", name: "Azure (T002)", requests: tMap["T002"].Azure },
      { tenant_id: "T003", name: "GCP (T003)", requests: tMap["T003"].GCP },
    ];
  }, [tenants]);

  const threatPieData = useMemo(() => {
    return tenants.map((t) => ({
      tenant_id: t.tenant_id,
      name: t.tenant_name,
      value: t.suspicious_events || 1,
    }));
  }, [tenants]);

  // Selected event details for Left Column AI Analysis
  const currentAnalysis = useMemo(() => {
    if (!selectedEvent) return null;
    const details = selectedEvent.details || {};
    const features = details.features || [3.0, 1.0, 5.0, 1.0, 1.0, 24.0, 14.0, 0.0];
    const explanation = details.explanation || {
      summary: "Classification based on elevated privilege indicator and abnormal container execution.",
      top_factors: [
        { friendly_name: "Elevated Privilege Flag", contribution_pct: 35.2 },
        { friendly_name: "Process Category (Shell)", contribution_pct: 28.4 },
        { friendly_name: "Falco Alert Priority", contribution_pct: 18.6 },
      ],
      attributions: {},
    };

    const isSuspicious = selectedEvent.risk_score >= 30;
    const suspiciousProb = selectedEvent.ml_confidence || 88.5;
    const normalProb = Math.max(0, 100 - suspiciousProb);

    return {
      model_name: details.model_name || "ThreatMLP-GlobalFedAvg (v2.1)",
      rule: details.rule || selectedEvent.event_type || "Runtime Threat",
      tenant_id: selectedEvent.tenant_id,
      isSuspicious,
      normalProb: normalProb.toFixed(1),
      suspiciousProb: suspiciousProb.toFixed(1),
      confidence: selectedEvent.ml_confidence || 92.4,
      risk_score: selectedEvent.risk_score,
      severity: selectedEvent.severity,
      features,
      explanation,
    };
  }, [selectedEvent]);

  return (
    <div className="shen-app">
      {/* SECTION 1: HEADER */}
      <header className="shen-header" id="overview">
        <div className="header-top-row">
          <div className="header-brand">
            <div className="brand-logo-row">
              <ShenMark className="header-mark" />
              <div>
                <h1>SHEN — Secure Hybrid Environment Network</h1>
              </div>
            </div>
          </div>
          <a className="account-link" href="/login" aria-label="Open account sign-in">
            <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
              <circle cx="12" cy="8" r="3.5" />
              <path d="M4.5 20a7.5 7.5 0 0 1 15 0" />
            </svg>
            <span>Account</span>
          </a>
        </div>

        <div className="header-meta">
          <nav className="header-nav">
            <a href="#overview" className={activeSection === "overview" ? "active" : ""} onClick={() => setActiveSection("overview")}>Overview</a>
            <a href="#clouds" className={activeSection === "clouds" ? "active" : ""} onClick={() => setActiveSection("clouds")}>Cloud Environments</a>
            <a href="#simulation" className={activeSection === "simulation" ? "active" : ""} onClick={() => setActiveSection("simulation")}>Live Simulation</a>
            <a href="#ai-detection" className={activeSection === "ai-detection" ? "active" : ""} onClick={() => setActiveSection("ai-detection")}>AI Detection</a>
            <a href="#threat-intel" className={activeSection === "threat-intel" ? "active" : ""} onClick={() => setActiveSection("threat-intel")}>Threat Intelligence</a>
            <a href="#attack-graph" className={activeSection === "attack-graph" ? "active" : ""} onClick={() => setActiveSection("attack-graph")}>Attack Graph</a>
            <a href="#analytics" className={activeSection === "analytics" ? "active" : ""} onClick={() => setActiveSection("analytics")}>Security Analytics</a>
            <a href="#reports" className={activeSection === "reports" ? "active" : ""} onClick={() => setActiveSection("reports")}>Reports</a>
            <a href="#architecture" className={activeSection === "architecture" ? "active" : ""} onClick={() => setActiveSection("architecture")}>Architecture</a>
          </nav>
        </div>
      </header>

      {/* SECTION 2: SYSTEM KPI CARDS */}
      <section className="kpi-section">
        <div className="kpi-card">
          <span className="kpi-label">TOTAL EVENTS PROCESSED</span>
          <div className="kpi-value green">{stats?.total_events || simState.total_events || 0}</div>
          <span className="kpi-sub">Normalized via Falco eBPF</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">SUSPICIOUS DETECTIONS</span>
          <div className="kpi-value red">{stats?.suspicious_events || simState.suspicious_events || 0}</div>
          <span className="kpi-sub">ThreatMLP Neural Inference</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">ACTIVE INCIDENTS</span>
          <div className="kpi-value purple-dark">{stats?.total_incidents || incidents.length || 0}</div>
          <span className="kpi-sub">Cross-Cloud Correlated</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">SYSTEM RISK LEVEL</span>
          <div className={`kpi-value ${stats?.current_risk_level === "high" ? "red" : stats?.current_risk_level === "medium" ? "amber" : "green"}`}>
            {(stats?.current_risk_level || "LOW").toUpperCase()} ({stats?.avg_risk_score || 0}/100)
          </div>
          <span className="kpi-sub">R = 0.5M + 0.3S + 0.2C</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">FEDERATED LEARNING</span>
          <div className="kpi-value purple-dark">Round {stats?.latest_round || rounds.length || 0}</div>
          <span className="kpi-sub">Model v2.1 (FedAvg Weighted)</span>
        </div>
      </section>

      {/* SECTION 3: THREE INDEPENDENT CLOUD ENVIRONMENTS */}
      <section className="section-container" id="clouds">
        <div className="section-title-row">
          <h2>Three Independent Cloud Environments</h2>
          <span className="section-badge">Live Multi-Tenant 2D Architecture</span>
        </div>
        <p className="section-desc">
          Autonomous simulated multi-cloud boundaries hosting compute, container workloads, telemetry sensors, and local AI clients communicating with SHEN.
        </p>

        <div className="clouds-grid">
          {/* AWS Cloud T001 */}
          <div className="cloud-card aws-theme">
            <div className="cloud-header">
              <div className="cloud-title-group">
                <span className="cloud-icon"><span className="cloud-mark" aria-hidden="true">☁️</span> AWS</span>
                <h3>Tenant T001 — AWS Cloud</h3>
              </div>
              <span className="tenant-badge aws">Namespace: tenant-aws</span>
            </div>

            <div className="cloud-architecture-diagram">
              <svg viewBox="0 0 400 180" className="cloud-svg">
                <rect x="10" y="10" width="380" height="160" rx="12" className="svg-boundary aws-stroke" />
                <text x="25" y="32" className="svg-label">AWS VPC & Cluster Boundary</text>

                {/* Compute */}
                <rect x="30" y="55" width="85" height="45" rx="6" className="svg-node" />
                <text x="72" y="77" className="svg-node-text" textAnchor="middle">EC2 Compute</text>
                <text x="72" y="91" className="svg-node-sub" textAnchor="middle">i-0a84f3c</text>

                {/* Container Workload */}
                <rect x="145" y="55" width="95" height="45" rx="6" className="svg-node" />
                <text x="192" y="77" className="svg-node-text" textAnchor="middle">Web Gateway</text>
                <text x="192" y="91" className="svg-node-sub" textAnchor="middle">Pod: envoy-gw</text>

                {/* Database */}
                <rect x="270" y="55" width="85" height="45" rx="6" className="svg-node" />
                <text x="312" y="77" className="svg-node-text" textAnchor="middle">RDS Aurora</text>
                <text x="312" y="91" className="svg-node-sub" textAnchor="middle">db.r6g.large</text>

                {/* Sensor & Local AI */}
                <rect x="70" y="120" width="115" height="36" rx="6" className="svg-sensor-node" />
                <text x="127" y="137" className="svg-node-text" textAnchor="middle">Falco eBPF Probe</text>
                <text x="127" y="149" className="svg-node-sub" textAnchor="middle">Sensor: Active</text>

                <rect x="215" y="120" width="115" height="36" rx="6" className="svg-fl-node" />
                <text x="272" y="137" className="svg-node-text" textAnchor="middle">Tenant-Local FL</text>
                <text x="272" y="149" className="svg-node-sub" textAnchor="middle">Client: T001</text>

                {/* Connection lines */}
                <line x1="115" y1="77" x2="145" y2="77" className="svg-line" />
                <line x1="240" y1="77" x2="270" y2="77" className="svg-line" />
                <line x1="192" y1="100" x2="127" y2="120" className="svg-line" />
                <line x1="192" y1="100" x2="272" y2="120" className="svg-line" />
                <PacketTrack d="M115 77H145" />
                <PacketTrack d="M115 77H145" delay={0.55} reverse />
                <PacketTrack d="M240 77H270" delay={0.2} />
                <PacketTrack d="M240 77H270" delay={0.75} reverse />
                <PacketTrack d="M192 100L127 120" delay={0.4} />
                <PacketTrack d="M192 100L127 120" delay={0.95} reverse />
                <PacketTrack d="M192 100L272 120" delay={0.6} />
                <PacketTrack d="M192 100L272 120" delay={1.15} reverse />
              </svg>
            </div>

            <div className="cloud-metrics-grid">
              <div className="cm-item">
                <span className="cm-label">Requests Processed</span>
                <span className="cm-val">{tenants.find((t) => t.tenant_id === "T001")?.requests_processed || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Normal Events</span>
                <span className="cm-val green">{tenants.find((t) => t.tenant_id === "T001")?.normal_events || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Suspicious Events</span>
                <span className="cm-val red">{tenants.find((t) => t.tenant_id === "T001")?.suspicious_events || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Sensor Status</span>
                <span className="cm-val tenant-status">{tenants.find((t) => t.tenant_id === "T001")?.sensor_status || "monitoring"}</span>
              </div>
            </div>
          </div>

          {/* Azure Cloud T002 */}
          <div className="cloud-card azure-theme">
            <div className="cloud-header">
              <div className="cloud-title-group">
                <span className="cloud-icon"><span className="cloud-mark" aria-hidden="true">☁️</span> Azure</span>
                <h3>Tenant T002 — Azure Cloud</h3>
              </div>
              <span className="tenant-badge azure">Namespace: tenant-azure</span>
            </div>

            <div className="cloud-architecture-diagram">
              <svg viewBox="0 0 400 180" className="cloud-svg">
                <rect x="10" y="10" width="380" height="160" rx="12" className="svg-boundary azure-stroke" />
                <text x="25" y="32" className="svg-label">Azure Virtual Network Boundary</text>

                {/* Compute */}
                <rect x="30" y="55" width="85" height="45" rx="6" className="svg-node" />
                <text x="72" y="77" className="svg-node-text" textAnchor="middle">Azure VM</text>
                <text x="72" y="91" className="svg-node-sub" textAnchor="middle">Standard_D4s</text>

                {/* Container Workload */}
                <rect x="145" y="55" width="95" height="45" rx="6" className="svg-node" />
                <text x="192" y="77" className="svg-node-text" textAnchor="middle">App Service</text>
                <text x="192" y="91" className="svg-node-sub" textAnchor="middle">Auth API</text>

                {/* Database */}
                <rect x="270" y="55" width="85" height="45" rx="6" className="svg-node" />
                <text x="312" y="77" className="svg-node-text" textAnchor="middle">Cosmos DB</text>
                <text x="312" y="91" className="svg-node-sub" textAnchor="middle">Global Replica</text>

                {/* Sensor & Local AI */}
                <rect x="70" y="120" width="115" height="36" rx="6" className="svg-sensor-node" />
                <text x="127" y="137" className="svg-node-text" textAnchor="middle">Falco eBPF Probe</text>
                <text x="127" y="149" className="svg-node-sub" textAnchor="middle">Sensor: Active</text>

                <rect x="215" y="120" width="115" height="36" rx="6" className="svg-fl-node" />
                <text x="272" y="137" className="svg-node-text" textAnchor="middle">Tenant-Local FL</text>
                <text x="272" y="149" className="svg-node-sub" textAnchor="middle">Client: T002</text>

                {/* Connection lines */}
                <line x1="115" y1="77" x2="145" y2="77" className="svg-line" />
                <line x1="240" y1="77" x2="270" y2="77" className="svg-line" />
                <line x1="192" y1="100" x2="127" y2="120" className="svg-line" />
                <line x1="192" y1="100" x2="272" y2="120" className="svg-line" />
                <PacketTrack d="M115 77H145" />
                <PacketTrack d="M115 77H145" delay={0.55} reverse />
                <PacketTrack d="M240 77H270" delay={0.2} />
                <PacketTrack d="M240 77H270" delay={0.75} reverse />
                <PacketTrack d="M192 100L127 120" delay={0.4} />
                <PacketTrack d="M192 100L127 120" delay={0.95} reverse />
                <PacketTrack d="M192 100L272 120" delay={0.6} />
                <PacketTrack d="M192 100L272 120" delay={1.15} reverse />
              </svg>
            </div>

            <div className="cloud-metrics-grid">
              <div className="cm-item">
                <span className="cm-label">Requests Processed</span>
                <span className="cm-val">{tenants.find((t) => t.tenant_id === "T002")?.requests_processed || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Normal Events</span>
                <span className="cm-val green">{tenants.find((t) => t.tenant_id === "T002")?.normal_events || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Suspicious Events</span>
                <span className="cm-val red">{tenants.find((t) => t.tenant_id === "T002")?.suspicious_events || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Sensor Status</span>
                <span className="cm-val tenant-status">{tenants.find((t) => t.tenant_id === "T002")?.sensor_status || "monitoring"}</span>
              </div>
            </div>
          </div>

          {/* GCP Cloud T003 */}
          <div className="cloud-card gcp-theme">
            <div className="cloud-header">
              <div className="cloud-title-group">
                <span className="cloud-icon"><span className="cloud-mark" aria-hidden="true">☁️</span> GCP</span>
                <h3>Tenant T003 — Google Cloud</h3>
              </div>
              <span className="tenant-badge gcp">Namespace: tenant-gcp</span>
            </div>

            <div className="cloud-architecture-diagram">
              <svg viewBox="0 0 400 180" className="cloud-svg">
                <rect x="10" y="10" width="380" height="160" rx="12" className="svg-boundary gcp-stroke" />
                <text x="25" y="32" className="svg-label">GCP Virtual Private Cloud</text>

                {/* Compute */}
                <rect x="30" y="55" width="85" height="45" rx="6" className="svg-node" />
                <text x="72" y="77" className="svg-node-text" textAnchor="middle">Compute Engine</text>
                <text x="72" y="91" className="svg-node-sub" textAnchor="middle">e2-standard-4</text>

                {/* Container Workload */}
                <rect x="145" y="55" width="95" height="45" rx="6" className="svg-node" />
                <text x="192" y="77" className="svg-node-text" textAnchor="middle">GKE Microservice</text>
                <text x="192" y="91" className="svg-node-sub" textAnchor="middle">Worker Pod</text>

                {/* Database */}
                <rect x="270" y="55" width="85" height="45" rx="6" className="svg-node" />
                <text x="312" y="77" className="svg-node-text" textAnchor="middle">Cloud Spanner</text>
                <text x="312" y="91" className="svg-node-sub" textAnchor="middle">Distributed DB</text>

                {/* Sensor & Local AI */}
                <rect x="70" y="120" width="115" height="36" rx="6" className="svg-sensor-node" />
                <text x="127" y="137" className="svg-node-text" textAnchor="middle">Falco eBPF Probe</text>
                <text x="127" y="149" className="svg-node-sub" textAnchor="middle">Sensor: Active</text>

                <rect x="215" y="120" width="115" height="36" rx="6" className="svg-fl-node" />
                <text x="272" y="137" className="svg-node-text" textAnchor="middle">Tenant-Local FL</text>
                <text x="272" y="149" className="svg-node-sub" textAnchor="middle">Client: T003</text>

                {/* Connection lines */}
                <line x1="115" y1="77" x2="145" y2="77" className="svg-line" />
                <line x1="240" y1="77" x2="270" y2="77" className="svg-line" />
                <line x1="192" y1="100" x2="127" y2="120" className="svg-line" />
                <line x1="192" y1="100" x2="272" y2="120" className="svg-line" />
                <PacketTrack d="M115 77H145" />
                <PacketTrack d="M115 77H145" delay={0.55} reverse />
                <PacketTrack d="M240 77H270" delay={0.2} />
                <PacketTrack d="M240 77H270" delay={0.75} reverse />
                <PacketTrack d="M192 100L127 120" delay={0.4} />
                <PacketTrack d="M192 100L127 120" delay={0.95} reverse />
                <PacketTrack d="M192 100L272 120" delay={0.6} />
                <PacketTrack d="M192 100L272 120" delay={1.15} reverse />
              </svg>
            </div>

            <div className="cloud-metrics-grid">
              <div className="cm-item">
                <span className="cm-label">Requests Processed</span>
                <span className="cm-val">{tenants.find((t) => t.tenant_id === "T003")?.requests_processed || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Normal Events</span>
                <span className="cm-val green">{tenants.find((t) => t.tenant_id === "T003")?.normal_events || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Suspicious Events</span>
                <span className="cm-val red">{tenants.find((t) => t.tenant_id === "T003")?.suspicious_events || 0}</span>
              </div>
              <div className="cm-item">
                <span className="cm-label">Sensor Status</span>
                <span className="cm-val tenant-status">{tenants.find((t) => t.tenant_id === "T003")?.sensor_status || "monitoring"}</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 4: LIVE REQUEST FLOW & SIMULATION CONTROLS */}
      <section className="section-container" id="simulation">
        <div className="section-title-row">
          <h2>Live Request Flow & Autonomous Simulation</h2>
          <span className="section-badge">Real-Time Event Processing Stream</span>
        </div>

        {/* Controls Bar */}
        <div className="sim-control-panel">
          <div className="control-group">
            <span className="control-label">Scenario Mode:</span>
            <button
              className={`mode-btn ${simMode === "normal_operations" ? "active" : ""}`}
              onClick={() => setSimMode("normal_operations")}
            >
              Normal Operations
            </button>
            <button
              className={`mode-btn ${simMode === "attack_simulation" ? "active" : ""}`}
              onClick={() => setSimMode("attack_simulation")}
            >
              Security Attack Simulation
            </button>
          </div>

          <div className="control-group">
            <span className="control-label">Speed Factor:</span>
            {[0.5, 1.0, 2.0, 4.0].map((s) => (
              <button
                key={s}
                className={`speed-btn ${simSpeed === s ? "active" : ""}`}
                onClick={() => handleSpeedChange(s)}
              >
                {s}x
              </button>
            ))}
          </div>

          <div className="control-actions">
            {simState.status === "running" ? (
              <button className="action-btn pause" onClick={handlePauseSim}>⏸️ Pause</button>
            ) : simState.status === "paused" ? (
              <button className="action-btn resume" onClick={handleResumeSim}>▶️ Resume</button>
            ) : (
              <button className="action-btn start" onClick={handleStartSim}>▶️ Start Simulation</button>
            )}
            <button className="action-btn stop" onClick={handleStopSim} disabled={simState.status === "idle"}>
              ⏹️ Stop
            </button>
            <button className="action-btn reset" onClick={handleResetSim}>
              🔄 Reset
            </button>
          </div>
        </div>

        {/* Animated Flow Visualization */}
        <div className="request-flow-canvas">
          <div className="flow-legend">
            <span className="leg-item"><span className="leg-dot blue" /> Normal Event</span>
            <span className="leg-item"><span className="leg-dot red" /> Suspicious Threat</span>
            <span className="leg-item"><span className="leg-dot amber" /> Cross-Cloud Incident</span>
            <span className="leg-item"><span className="leg-dot purple" /> Federated FedAvg</span>
          </div>

          <div className="flow-pipeline-nodes">
            {PIPELINE_STAGES.map((stage, idx) => (
              <React.Fragment key={stage.id}>
                <div className={`flow-node ${activeStage === stage.id ? "active-glow" : ""}`}>
                  <div className="node-icon"><FlowIcon type={stage.icon} /></div>
                  <div className="node-name">{stage.name}</div>
                  <div className="node-sub">{stage.sub}</div>
                </div>
                {idx < PIPELINE_STAGES.length - 1 && <div className="flow-arrow">➔</div>}
              </React.Fragment>
            ))}
          </div>
        </div>
      </section>

      {/* SECTION 5: AI ANALYSIS & LIVE LOG DETAILS (Two-Column Layout) */}
      <section className="section-container" id="ai-detection">
        <div className="section-title-row">
          <h2>AI Threat Analysis & Live Runtime Log</h2>
          <span className="section-badge">Dual-Pane SOC Inspection</span>
        </div>

        <div className="dual-pane-grid">
          {/* LEFT: AI ANALYSIS */}
          <div className="ai-analysis-card">
            <div className="card-header-styled">
              <h3>🧠 ThreatMLP Neural Inference & Explainability</h3>
              <span className="model-tag">{currentAnalysis?.model_name || "ThreatMLP-GlobalFedAvg"}</span>
            </div>

            {currentAnalysis ? (
              <div className="ai-analysis-body">
                <div className="detection-outcome-row">
                  <div>
                    <span className="detection-label">Triggered Rule:</span>
                    <h4 className="detection-rule">{currentAnalysis.rule}</h4>
                    <span className="detection-tenant">Tenant: {currentAnalysis.tenant_id}</span>
                  </div>
                  <div className={`prediction-badge ${currentAnalysis.isSuspicious ? "badge-suspicious" : "badge-normal"}`}>
                    {currentAnalysis.isSuspicious ? "⚠️ SUSPICIOUS DETECTED" : "✅ NORMAL BEHAVIOR"}
                  </div>
                </div>

                {/* Probability meters */}
                <div className="prob-meter-group">
                  <div className="prob-bar-row">
                    <span className="prob-label">Normal Probability: {currentAnalysis.normalProb}%</span>
                    <div className="bar-track">
                      <div className="bar-fill green" style={{ width: `${currentAnalysis.normalProb}%` }} />
                    </div>
                  </div>
                  <div className="prob-bar-row">
                    <span className="prob-label">Suspicious Probability: {currentAnalysis.suspiciousProb}%</span>
                    <div className="bar-track">
                      <div className="bar-fill red" style={{ width: `${currentAnalysis.suspiciousProb}%` }} />
                    </div>
                  </div>
                </div>

                {/* Canonical 8 Features */}
                <div className="features-inspection-box">
                  <h5>Extracted Canonical 8-Feature Contract</h5>
                  <div className="features-chips-grid">
                    {FEATURE_NAMES.map((name, idx) => (
                      <div key={name} className="feature-chip">
                        <span className="f-name">{name}</span>
                        <span className="f-val">{currentAnalysis.features[idx] !== undefined ? currentAnalysis.features[idx] : "0.0"}</span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Explainability Breakdown */}
                <div className="explainability-box">
                  <h5>Feature Attribution & Contribution to Threat Score</h5>
                  <p className="explain-summary">{currentAnalysis.explanation.summary}</p>
                  <div className="explain-factors-list">
                    {currentAnalysis.explanation.top_factors?.map((f: any) => (
                      <div key={f.friendly_name} className="factor-row">
                        <span className="factor-name">{f.friendly_name}</span>
                        <div className="factor-bar-track">
                          <div className="factor-bar-fill" style={{ width: `${Math.min(100, f.contribution_pct)}%` }} />
                        </div>
                        <span className="factor-pct">+{f.contribution_pct.toFixed(1)}%</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <div className="empty-state">
                <p>Select an event from the live log or start simulation to inspect neural network inference.</p>
              </div>
            )}
          </div>

          {/* RIGHT: LIVE LOG DETAILS */}
          <div className="live-log-card">
            <div className="card-header-styled">
              <h3>📡 Real-Time Security Event Stream</h3>
              <span className="event-count-badge">{filteredEvents.length} Events</span>
            </div>

            {/* Filter Bar */}
            <div className="log-filter-bar">
              <input
                type="text"
                placeholder="Search rule, tenant or signature..."
                className="log-search-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              <select className="log-select" value={tenantFilter} onChange={(e) => setTenantFilter(e.target.value)}>
                <option value="all">All Clouds</option>
                <option value="t001">AWS (T001)</option>
                <option value="t002">Azure (T002)</option>
                <option value="t003">GCP (T003)</option>
              </select>
              <select className="log-select" value={classFilter} onChange={(e) => setClassFilter(e.target.value)}>
                <option value="all">All Classes</option>
                <option value="suspicious">Suspicious</option>
                <option value="normal">Normal</option>
              </select>
              <select className="log-select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                <option value="all">All Severities</option>
                <option value="high">High Risk</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            {/* Log Table */}
            <div className="table-wrapper">
              <table className="log-table">
                <thead>
                  <tr>
                    <th>Alert ID</th>
                    <th>Cloud</th>
                    <th>Rule Trigger</th>
                    <th>Severity</th>
                    <th>Risk Score</th>
                    <th>Confidence</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.length > 0 ? (
                    filteredEvents.map((a) => (
                      <tr
                        key={a.alert_id}
                        className={`table-row ${selectedEvent?.alert_id === a.alert_id ? "selected-row" : ""}`}
                        onClick={() => setSelectedEvent(a)}
                      >
                        <td>#{a.alert_id}</td>
                        <td>
                          <span className={`tenant-mini-badge ${a.tenant_id.toLowerCase()}`}>{a.tenant_id}</span>
                        </td>
                        <td className="rule-cell">{a.details?.rule || a.event_type}</td>
                        <td>
                          <span className={`severity-tag ${a.severity}`}>{a.severity.toUpperCase()}</span>
                        </td>
                        <td className="score-cell">
                          <span className={`score-badge ${a.risk_score >= 70 ? "high" : a.risk_score >= 30 ? "med" : "low"}`}>
                            {a.risk_score}
                          </span>
                        </td>
                        <td>{a.ml_confidence}%</td>
                        <td>
                          <button
                            className="inspect-btn"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedEvent(a);
                            }}
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={7} className="no-events">
                        No events match the current filter criteria.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION: THREAT INTELLIGENCE ENGINE (MODULE ONE) */}
      <ThreatIntelligenceView
        apiBase={API_BASE}
        onSelectEvent={handleSelectEventById}
        liveTrigger={liveIntelTrigger}
      />

      {/* SECTION: CROSS-CLOUD ATTACK GRAPH (MODULE TWO) */}
      <AttackGraphView
        apiBase={API_BASE}
        onSelectEvent={handleSelectEventById}
        liveTrigger={liveIntelTrigger}
      />

      {/* SECTION 6: SECURITY ANALYTICS */}
      <section className="section-container" id="analytics">
        <div className="section-title-row">
          <h2>Security Analytics & Convergence Metrics</h2>
          <span className="section-badge">Real-Time Threat Telemetry</span>
        </div>

        <div className="charts-grid">
          {/* Chart 1: Multi-Cloud Activity Over Time */}
          <div className="chart-card">
            <h4>Multi-Cloud Activity Over Time (Requests)</h4>
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={cloudActivityData}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border-color)" />
                <XAxis dataKey="name" stroke="#a3a3a3" />
                <YAxis stroke="#a3a3a3" />
                <Tooltip contentStyle={{ backgroundColor: "var(--bg-card)", borderColor: "var(--border-color)", color: "#f8fafc" }} />
                <Bar dataKey="requests" radius={[4, 4, 0, 0]}>
                  {cloudActivityData.map((tenant) => (
                    <Cell key={tenant.tenant_id} fill={TENANT_COLORS[tenant.tenant_id] ?? "#d0d0d0"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          {/* Chart 2: Threat Distribution by Cloud */}
          <div className="chart-card">
            <h4>Threat Distribution by Cloud Tenant</h4>
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie data={threatPieData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={75} label>
                  {threatPieData.map((tenant) => (
                    <Cell key={tenant.tenant_id} fill={TENANT_COLORS[tenant.tenant_id] ?? "#d0d0d0"} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: "var(--bg-card)", borderColor: "var(--border-color)", color: "#f8fafc" }} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          </div>

          {/* Chart 3: Federated Learning Convergence */}
          <div className="chart-card">
            <h4>Federated Learning Convergence (FedAvg Global Accuracy)</h4>
            <ResponsiveContainer width="100%" height={220}>
              <LineChart data={rounds.length > 0 ? rounds : [{ round_id: 1, global_accuracy: 0.78, global_f1: 0.79 }, { round_id: 2, global_accuracy: 0.84, global_f1: 0.85 }, { round_id: 3, global_accuracy: 0.88, global_f1: 0.89 }]}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border-color)" />
                <XAxis dataKey="round_id" stroke="#a3a3a3" />
                <YAxis stroke="#a3a3a3" domain={[0.6, 1.0]} />
                <Tooltip contentStyle={{ backgroundColor: "var(--bg-card)", borderColor: "var(--border-color)", color: "#f8fafc" }} />
                <Legend />
                <Line type="monotone" dataKey="global_accuracy" name="Global Accuracy" stroke="var(--text-main)" strokeWidth={2} dot={{ r: 4 }} />
                <Line type="monotone" dataKey="global_f1" name="Global F1-Score" stroke={TENANT_COLORS.T003} strokeWidth={2} dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>

          {/* Chart 4: Confusion Matrix */}
          <div className="chart-card">
            <h4>Model Confusion Matrix (Held-Out Evaluation)</h4>
            <div className="cm-matrix-grid">
              <div className="cm-cell tp">
                <span className="cm-label">True Positive (TP)</span>
                <span className="cm-number">94</span>
                <span className="cm-sub">Suspicious correctly classified</span>
              </div>
              <div className="cm-cell fp">
                <span className="cm-label">False Positive (FP)</span>
                <span className="cm-number">0</span>
                <span className="cm-sub">Normal falsely flagged</span>
              </div>
              <div className="cm-cell fn">
                <span className="cm-label">False Negative (FN)</span>
                <span className="cm-number">1</span>
                <span className="cm-sub">Threat missed</span>
              </div>
              <div className="cm-cell tn">
                <span className="cm-label">True Negative (TN)</span>
                <span className="cm-number">131</span>
                <span className="cm-sub">Normal correctly cleared</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 7: SECURITY REPORT & AUDIT ACTIONS */}
      <section className="section-container" id="reports">
        <div className="section-title-row">
          <h2>Security Audit Report & Adaptive Enforcement</h2>
          <span className="section-badge">Administrator Approval Gate</span>
        </div>

        {actionMessage && <div className="toast-notification">{actionMessage}</div>}

        <div className="reports-layout-grid">
          {/* Executive Security Report Summary */}
          <div className="report-summary-card">
            <h3><ShenMark className="inline-mark" /> Executive Security Summary</h3>
            <p className="report-lead">
              Automated multi-cloud runtime monitoring concluded. Federated Learning models maintained high classification accuracy across isolated tenant data without exposing raw event rows.
            </p>

            <div className="report-stats-grid">
              <div className="rs-item">
                <span className="rs-label">Total Simulated Events</span>
                <span className="rs-val">{simState.total_events || stats?.total_events || 0}</span>
              </div>
              <div className="rs-item">
                <span className="rs-label">Suspicious Detections</span>
                <span className="rs-val red">{simState.suspicious_events || stats?.suspicious_events || 0}</span>
              </div>
              <div className="rs-item">
                <span className="rs-label">Coordinated Incidents</span>
                <span className="rs-val amber">{stats?.total_incidents || incidents.length || 0}</span>
              </div>
              <div className="rs-item">
                <span className="rs-label">Quarantines Enforced</span>
                <span className="rs-val green">{stats?.quarantined_count || 0}</span>
              </div>
            </div>

            <div className="report-actions-row">
              <button
                className="report-download-btn"
                onClick={() => {
                  const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(stats, null, 2));
                  const downloadAnchor = document.createElement("a");
                  downloadAnchor.setAttribute("href", dataStr);
                  downloadAnchor.setAttribute("download", `SHEN_Report_${Date.now()}.json`);
                  document.body.appendChild(downloadAnchor);
                  downloadAnchor.click();
                  downloadAnchor.remove();
                }}
              >
                📥 Download JSON Report
              </button>
              <button className="report-download-btn secondary" onClick={() => window.print()}>
                🖨️ Print / Export PDF
              </button>
            </div>
          </div>

          {/* Adaptive Enforcement Approvals */}
          <div className="enforcement-card">
            <h3><ShenMark className="inline-mark" /> Administrator Response Approvals (Calico NetworkPolicy)</h3>
            <p className="enforcement-lead">
              Security isolation recommendations remain gated behind administrator approval. Potentially disruptive quarantine policies are never automatically applied.
            </p>

            <div className="responses-list">
              {responses.length > 0 ? (
                responses.map((r) => (
                  <div key={r.action_id} className={`action-item ${r.status}`}>
                    <div className="action-info">
                      <div className="action-title-row">
                        <span className="action-id">Action #{r.action_id}</span>
                        <span className={`tenant-mini-badge ${r.tenant_id.toLowerCase()}`}>{r.tenant_id}</span>
                        <span className={`status-tag ${r.status}`}>{r.status.toUpperCase()}</span>
                      </div>
                      <p className="action-desc">
                        Target Alert #{r.alert_id} — Policy: <strong>{r.action}</strong>
                      </p>
                    </div>

                    <div className="action-btn-group">
                      {r.policy_yaml && (
                        <button className="view-yaml-btn" onClick={() => setSelectedPolicyYaml(r.policy_yaml || null)}>
                          Inspect YAML
                        </button>
                      )}
                      {r.status === "pending" && (
                        <>
                          <button className="approve-btn" onClick={() => handleApproveAction(r.action_id)}>
                            Approve
                          </button>
                          <button className="reject-btn" onClick={() => handleRejectAction(r.action_id)}>
                            Reject
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                ))
              ) : (
                <p className="no-actions">No adaptive quarantine policies currently pending administrator approval.</p>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 9: COMPLETE SHEN ARCHITECTURE FLOW DIAGRAM */}
      <section className={`section-container ${archZoomed ? "architecture-section-zoomed" : ""}`} id="architecture">
        <div className="section-title-row">
          <h2>Complete SHEN Interactive Architecture Flow</h2>
          <span className="section-badge">Full End-to-End Defense Pipeline</span>
        </div>
        <p className="section-desc">
          Interactive, responsive architecture diagram illustrating the end-to-end telemetry flow, feature extraction, neural classification, federated weight exchange, risk assessment, and approval-gated enforcement.
        </p>

        <div className={`architecture-diagram-container ${archZoomed ? "zoomed" : ""}`}>
          <div className="arch-controls-bar">
            <div className="arch-controls-actions">
              <button
                type="button"
                className="zoom-toggle-btn tour-toggle-btn"
                aria-pressed={architectureTourStep !== null}
                onClick={() => setArchitectureTourStep(architectureTourStep === null ? 0 : null)}
              >
                {architectureTourStep === null ? "▶ Start Explanation" : "■ Stop Explanation"}
              </button>
            <button className="zoom-toggle-btn" onClick={() => setArchZoomed(!archZoomed)}>
              {archZoomed ? "🔍 Shrink View" : "🔍 Expand Fullscreen"}
            </button>
            </div>
          </div>

          {architectureTourStep !== null && (
            <div className="architecture-tour-panel" role="status" aria-live="polite">
              <span className="architecture-tour-progress">
                Stage {architectureTourStep + 1} of {ARCHITECTURE_TOUR_STEPS.length} · 3 seconds each
              </span>
              <strong>{ARCHITECTURE_TOUR_STEPS[architectureTourStep].title}</strong>
              <p>{ARCHITECTURE_TOUR_STEPS[architectureTourStep].description}</p>
            </div>
          )}

          <svg viewBox="0 0 1000 480" className="arch-full-svg">
            {/* Stage 1: Cloud Tenants */}
            <rect x="20" y="40" width="130" height="90" rx="8" className={`arch-box ${architectureTourStep === 0 ? "tour-active" : ""}`} />
            <text x="85" y="70" className="arch-title" textAnchor="middle">AWS T001</text>
            <text x="85" y="90" className="arch-sub" textAnchor="middle">tenant-aws</text>
            <text x="85" y="110" className="arch-sub" textAnchor="middle">Local Telemetry</text>

            <rect x="20" y="150" width="130" height="90" rx="8" className={`arch-box ${architectureTourStep === 0 ? "tour-active" : ""}`} />
            <text x="85" y="180" className="arch-title" textAnchor="middle">Azure T002</text>
            <text x="85" y="200" className="arch-sub" textAnchor="middle">tenant-azure</text>
            <text x="85" y="220" className="arch-sub" textAnchor="middle">Local Telemetry</text>

            <rect x="20" y="260" width="130" height="90" rx="8" className={`arch-box ${architectureTourStep === 0 ? "tour-active" : ""}`} />
            <text x="85" y="290" className="arch-title" textAnchor="middle">GCP T003</text>
            <text x="85" y="310" className="arch-sub" textAnchor="middle">tenant-gcp</text>
            <text x="85" y="330" className="arch-sub" textAnchor="middle">Local Telemetry</text>

            {/* Stage 2: Monitoring & Event Collector */}
            <rect x="180" y="140" width="120" height="110" rx="8" className={`arch-box ${architectureTourStep === 1 ? "tour-active" : ""}`} />
            <text x="240" y="175" className="arch-title" textAnchor="middle">Falco Collector</text>
            <text x="240" y="195" className="arch-sub" textAnchor="middle">eBPF + Webhook</text>
            <text x="240" y="215" className="arch-sub" textAnchor="middle">/api/events/ingest</text>

            {/* Stage 3: Normalization & Feature Extraction */}
            <rect x="330" y="140" width="130" height="110" rx="8" className={`arch-box ${architectureTourStep === 2 ? "tour-active" : ""}`} />
            <text x="395" y="170" className="arch-title" textAnchor="middle">Feature Extract</text>
            <text x="395" y="190" className="arch-sub" textAnchor="middle">8 float32 Inputs</text>
            <text x="395" y="210" className="arch-sub" textAnchor="middle">ToN-IoT · CIC-IDS</text>

            {/* Stage 4: Neural Network ThreatMLP / ThreatNeuralNet */}
            <rect x="490" y="130" width="140" height="130" rx="8" className={`arch-box highlight-box ${architectureTourStep === 3 ? "tour-active" : ""}`} />
            <text x="560" y="160" className="arch-title" textAnchor="middle">ThreatMLP</text>
            <text x="560" y="180" className="arch-sub" textAnchor="middle">8 → 64 → 32 → 2</text>
            <text x="560" y="200" className="arch-sub" textAnchor="middle">ReLU · Dropout(0.2)</text>
            <text x="560" y="220" className="arch-sub" textAnchor="middle">Feature Attribution</text>

            {/* Stage 5: Federated Learning Coordinator */}
            <rect x="490" y="310" width="140" height="100" rx="8" className={`arch-box fl-box ${architectureTourStep === 4 ? "tour-active" : ""}`} />
            <text x="560" y="340" className="arch-title" textAnchor="middle">FedAvg Coordinator</text>
            <text x="560" y="360" className="arch-sub" textAnchor="middle">Weights Only (No Raw)</text>
            <text x="560" y="380" className="arch-formula" textAnchor="middle">W = Σ (n_k / N) W_k</text>

            {/* Stage 6: Cross-Cloud Intelligence, MITRE & Risk Engine */}
            <rect x="660" y="130" width="140" height="130" rx="8" className={`arch-box ${architectureTourStep === 5 ? "tour-active" : ""}`} />
            <text x="730" y="160" className="arch-title" textAnchor="middle">Risk &amp; Intel</text>
            <text x="730" y="180" className="arch-formula" textAnchor="middle">R = 0.5M + 0.3S + 0.2C</text>
            <text x="730" y="200" className="arch-sub" textAnchor="middle">300s Cross-Cloud</text>
            <text x="730" y="220" className="arch-sub" textAnchor="middle">MITRE ATT&amp;CK · Graph</text>

            {/* Stage 7: Admin Approval & Adaptive Enforcement */}
            <rect x="830" y="130" width="140" height="130" rx="8" className={`arch-box ${architectureTourStep === 6 ? "tour-active" : ""}`} />
            <text x="900" y="160" className="arch-title" textAnchor="middle">Admin Approval</text>
            <text x="900" y="180" className="arch-sub" textAnchor="middle">Calico NetPolicy</text>
            <text x="900" y="200" className="arch-sub" textAnchor="middle">Adaptive Isolation</text>
            <text x="900" y="220" className="arch-sub" textAnchor="middle">Approve / Reject Gate</text>

            {/* Connecting Lines */}
            <path d="M 150 85 L 180 180" className={`arch-path ${architectureTourStep === 0 ? "tour-path" : ""}`} />
            <path d="M 150 195 L 180 195" className={`arch-path ${architectureTourStep === 0 ? "tour-path" : ""}`} />
            <path d="M 150 305 L 180 210" className={`arch-path ${architectureTourStep === 0 ? "tour-path" : ""}`} />

            <path d="M 300 195 L 330 195" className={`arch-path ${architectureTourStep === 1 ? "tour-path" : ""}`} />
            <path d="M 460 195 L 490 195" className={`arch-path ${architectureTourStep === 2 ? "tour-path" : ""}`} />
            <path d="M 630 195 L 660 195" className={`arch-path ${architectureTourStep === 3 ? "tour-path" : ""}`} />
            <path d="M 800 195 L 830 195" className={`arch-path ${architectureTourStep === 5 || architectureTourStep === 6 ? "tour-path" : ""}`} />

            {/* FL connecting lines */}
            <path d="M 560 260 L 560 310" className={`arch-path purple ${architectureTourStep === 4 ? "tour-path" : ""}`} />
          </svg>
        </div>
      </section>

      {/* SECTION 8: FLOATING SHEN AI CHATBOT WIDGET */}
      <div className="floating-chat-container">
        {!chatOpen && (
          <button className="chat-toggle-btn" onClick={() => setChatOpen(true)}>
            <span className="chat-btn-icon">💬</span>
            <span className="chat-btn-label">SHEN AI Assistant</span>
          </button>
        )}

        {chatOpen && (
          <div className="chat-window">
            <div className="chat-header">
              <div className="chat-header-title">
                <span className="ai-dot" />
                <h4>SHEN Security AI Assistant</h4>
              </div>
              <button className="chat-close-btn" onClick={() => setChatOpen(false)}>✕</button>
            </div>

            <div className="chat-messages-body">
              {chatMessages.map((m, idx) => (
                <div key={idx} className={`chat-message ${m.sender}`}>
                  <div className="message-text">{m.text}</div>
                  <span className="message-time">{m.time}</span>
                </div>
              ))}
              {chatLoading && (
                <div className="chat-message shen loading">
                  <span className="typing-dots">Analyzing SHEN backend telemetry...</span>
                </div>
              )}
            </div>

            {/* Quick Prompt Chips */}
            <div className="quick-chips-row">
              <button
                className="chip-btn"
                onClick={() => {
                  setChatInput("Why was this AWS request marked suspicious?");
                }}
              >
                Why AWS suspicious?
              </button>
              <button
                className="chip-btn"
                onClick={() => {
                  setChatInput("Which cloud has the highest suspicious activity?");
                }}
              >
                Highest threat cloud?
              </button>
              <button
                className="chip-btn"
                onClick={() => {
                  setChatInput("Explain the latest cross-cloud incident.");
                }}
              >
                Explain incident
              </button>
              <button
                className="chip-btn"
                onClick={() => {
                  setChatInput("Summarize the current simulation.");
                }}
              >
                Summarize simulation
              </button>
            </div>

            <form className="chat-input-form" onSubmit={handleSendChat}>
              <input
                type="text"
                placeholder="Ask about threats, incidents, or FL rounds..."
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                className="chat-text-input"
              />
              <button type="submit" className="chat-send-btn" disabled={chatLoading}>
                Send
              </button>
            </form>
          </div>
        )}
      </div>

      {/* YAML Modal */}
      {selectedPolicyYaml && (
        <div className="modal-overlay" onClick={() => setSelectedPolicyYaml(null)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Calico NetworkPolicy Manifest</h3>
              <button className="modal-close" onClick={() => setSelectedPolicyYaml(null)}>✕</button>
            </div>
            <pre className="yaml-code-block">{selectedPolicyYaml}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
