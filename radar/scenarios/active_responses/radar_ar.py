#!/usr/bin/env python3

import sys
import json
import os
import re
import time
import yaml
import smtplib
import ssl
import hashlib
import ipaddress
import traceback
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Optional
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


def _parse_bool(v, default=False):
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "y", "on")

def _safe_str(v):
    return "" if v is None else str(v)


# Active-response targets come from alert fields that log writers control, so
# they are validated before being sent to an agent (the agent scripts check again).
_AR_USERNAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
_AR_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]*$")

SUPPORTED_MITIGATIONS = frozenset({"firewall-drop", "lock_user_linux.sh", "terminate_service.sh"})

MANAGER_AGENT_ID = "000"
_ORIGIN_AGENT_ID_RE = re.compile(r"^[0-9]{1,10}$")
_ORIGIN_AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ORIGIN_TAIL_RE = re.compile(
    r"""origin_agent_id=(?P<q1>['"])(?P<id>[^'"]*)(?P=q1) """
    r"""origin_agent_name=(?P<q2>['"])(?P<name>[^'"]*)(?P=q2)\s*$"""
)


def origin_agent(obj: dict) -> tuple:
    """(agent_id, agent_name) of the agent an alert/event really came from"""
    agent = (obj or {}).get("agent") or {}
    a_id = _safe_str(agent.get("id")).strip()
    a_name = _safe_str(agent.get("name")).strip()
    if a_id != MANAGER_AGENT_ID:
        return a_id, a_name

    data = (obj or {}).get("data") or {}
    o_id = _safe_str(data.get("radar_origin_agent_id")).strip()
    o_name = _safe_str(data.get("radar_origin_agent_name")).strip()
    if not o_name:
        m = _ORIGIN_TAIL_RE.search(_safe_str((obj or {}).get("full_log")))
        if m:
            o_id, o_name = m.group("id").strip(), m.group("name").strip()
    if not _ORIGIN_AGENT_NAME_RE.match(o_name):
        return a_id, a_name
    if not _ORIGIN_AGENT_ID_RE.match(o_id):
        o_id = ""
    return o_id, o_name


def _strip_service_suffix(name: str) -> str:
    return name[:-len(".service")] if name.endswith(".service") else name


def _is_remote_ipv4(v: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(v)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip == ipaddress.IPv4Address("255.255.255.255"))


class NeverBlock:

    DEFAULTS = ("127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "::/128",
                "224.0.0.0/4", "ff00::/8", "255.255.255.255/32")

    def __init__(self, logger=None, cfg: Optional[dict] = None, use_env: bool = True):
        self.logger = logger
        entries = list(self.DEFAULTS)
        entries += list(((cfg or {}).get("global") or {}).get("never_block") or [])
        if use_env:
            entries += self._own_addresses()
        self.networks = []
        for entry in entries:
            try:
                self.networks.append(ipaddress.ip_network(_safe_str(entry).strip(), strict=False))
            except ValueError:
                if logger:
                    logger.log("WARNING", "Ignoring invalid never_block entry", entry=_safe_str(entry))

    @staticmethod
    def _own_addresses() -> list:
        out = [a.strip() for a in _safe_str(os.environ.get("RADAR_MANAGER_ADDRESS")).split(",") if a.strip()]
        for key in ("OS_URL", "WAZUH_API_URL"):
            host = re.sub(r"^[a-z]+://", "", _safe_str(os.environ.get(key)).strip(), flags=re.I)
            host = host.split("/", 1)[0].rsplit(":", 1)[0].strip("[]")
            try:
                ipaddress.ip_address(host)
                out.append(host)
            except ValueError:
                pass
        return out

    def contains(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(_safe_str(ip).strip())
        except ValueError:
            return True
        return any(addr.version == n.version and addr in n for n in self.networks)


def _utc_now():
    return datetime.now(timezone.utc)


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()

def _to_float(v, default=0.0) -> float:
    try:
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str) and v.strip():
            return float(v.strip())
    except Exception:
        return default
    return default


def _parse_iso(ts: str):
    ts = _safe_str(ts).strip()
    if not ts:
        return None
    try:
        if ts.endswith("Z"):
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        match = re.match(r"^(.*)([+-])(\d{2})(\d{2})$", ts)
        if match:
            ts = f"{match.group(1)}{match.group(2)}{match.group(3)}:{match.group(4)}"
        return datetime.fromisoformat(ts)
    except Exception:
        return None

def _get_tier_boundaries(cfg: dict):
    tiers = cfg.get("tiers") or {}
    t1_min = _to_float(tiers.get("tier1_min"), 0.0)
    t1_max = _to_float(tiers.get("tier1_max"), 0.33)
    t2_max = _to_float(tiers.get("tier2_max"), 0.66)
    if t1_min < 0.0:
        t1_min = 0.0
    if t1_max < t1_min:
        t1_max = t1_min
    if t2_max < t1_max:
        t2_max = t1_max
    if t2_max > 1.0:
        t2_max = 1.0
    if t1_max > 1.0:
        t1_max = 1.0
    return t1_min, t1_max, t2_max


def _dotted_get(data: dict, path: str):
    if not isinstance(data, dict):
        return None
    if path in data:
        return data[path]
    node = data
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _parse_env_value(raw: str):
    raw = raw.strip()
    if raw.startswith("'"):
        end = raw.find("'", 1)
        if end < 0:
            return None
        rest = raw[end + 1:].strip()
        return raw[1:end] if (not rest or rest.startswith("#")) else None
    if raw.startswith('"'):
        out, i = [], 1
        while i < len(raw):
            ch = raw[i]
            if ch == "\\" and i + 1 < len(raw) and raw[i + 1] in '\\"$`':
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                rest = raw[i + 1:].strip()
                return "".join(out) if (not rest or rest.startswith("#")) else None
            out.append(ch)
            i += 1
        return None
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()
# end _parse_env_value


_ENV_LINE_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


class EnvLoader:
    @staticmethod
    def load():
        candidates = [
            Path("/var/ossec/active-response/bin/active_responses.env"),
            Path(__file__).with_name("active_responses.env"),
        ]
        env_file = next((p for p in candidates if p.exists()), None)
        if not env_file:
            return
        with env_file.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = _ENV_LINE_RE.match(line)
                if not m:
                    continue
                value = _parse_env_value(m.group(2))
                if value is not None:
                    os.environ.setdefault(m.group(1), value)


class Logger:
    def __init__(self, logfile: str):
        self.logfile = logfile
        self.debug_log = _parse_bool(os.environ.get("AR_DEBUG_LOG"), default=True)

    def log(self, level: str, msg: str, **ctx) -> None:
        ts = _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
        ctx_str = " " + json.dumps(ctx, separators=(",", ":"), ensure_ascii=False) if ctx else ""
        line = f"{ts} [{level}] {msg}{ctx_str}\n"
        try:
            with open(self.logfile, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            sys.stderr.write(line)

    def log_debug(self, level: str, msg: str, **ctx) -> None:
        """For rule-chain / contextual-event dumps that can get very large
        (raw OpenSearch hits, DECIPHER payloads). Gated by AR_DEBUG_LOG in
        active_responses.env -- defaults to yes (unchanged behavior); set
        to no to stop writing these specific entries. Everything else
        (decisions, errors, the audit trail) always logs regardless."""
        if not self.debug_log:
            return
        self.log(level, msg, **ctx)


class ConfigLoader:
    def __init__(self, logger: Logger, config_path: Path):
        self.logger = logger
        self.config_path = config_path

    def load(self) -> dict:
        if not self.config_path.exists():
            self.logger.log("WARNING", "Config not found", file=str(self.config_path))
            return {"scenarios": {}}
        try:
            with self.config_path.open(encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
            self.logger.log("INFO", "Config loaded", scenarios=list((cfg.get("scenarios") or {}).keys()))
            return cfg
        except Exception as e:
            self.logger.log("ERROR", "Config load failed", error=str(e))
            return {"scenarios": {}}


class WazuhInputHandler:
    def __init__(self, logger: Logger):
        self.logger = logger

    def read_alert(self):
        input_str = ""
        line = sys.stdin.readline()
        if line:
            input_str += line.strip()

        if not input_str.strip():
            self.logger.log("WARNING", "No input received")
            return None

        try:
            dec = json.JSONDecoder()
            wrapper, _ = dec.raw_decode(input_str.lstrip())
            if not isinstance(wrapper, dict):
                self.logger.log("ERROR", "Invalid wrapper format")
                return None

            alert = wrapper.get("parameters", {}).get("alert", {})
            if not alert:
                self.logger.log("ERROR", "No alert in wrapper")
                return None

            self.logger.log("INFO", "Alert parsed", rule_id=(alert.get("rule") or {}).get("id"))
            return alert
        except Exception as e:
            self.logger.log("ERROR", "Failed to parse input", error=str(e))
            return None


class ScenarioIdentifier:
    def __init__(self, logger: Logger, cfg: dict):
        self.logger = logger
        self.scenarios = cfg.get("scenarios") or {}

    @staticmethod
    def _rule_ids(block: dict) -> set:
        return {str(x) for x in (block.get("rule_ids") or [])}

    @staticmethod
    def _rule_groups(block: dict) -> set:
        return {str(g).strip().lower() for g in (block.get("rule_groups") or []) if _safe_str(g).strip()}

    def identify(self, alert: dict):
        rule = alert.get("rule") or {}
        rule_id = _safe_str(rule.get("id"))
        alert_groups = {str(g).strip().lower() for g in (rule.get("groups") or []) if _safe_str(g).strip()}

        for scenario_name, scfg in self.scenarios.items():
            is_ad = rule_id in self._rule_ids(scfg.get("ad") or {})
            is_sig = rule_id in self._rule_ids(scfg.get("signature") or {})
            if is_ad or is_sig:
                detection = "hybrid" if (is_ad and is_sig) else ("ad" if is_ad else "signature")
                self.logger.log("INFO", "Scenario identified", scenario=scenario_name,
                                 detection=detection, rule_id=rule_id, matched_by="rule_id")
                return {"name": scenario_name, "detection": detection, "config": scfg,
                        "alert": alert, "matched_by": "rule_id", "matched_group": None}

        candidates = []
        for scenario_name, scfg in self.scenarios.items():
            ad_groups = self._rule_groups(scfg.get("ad") or {})
            sig_groups = self._rule_groups(scfg.get("signature") or {})
            ad_hit = bool(alert_groups & ad_groups)
            sig_hit = bool(alert_groups & sig_groups)
            if not (ad_hit or sig_hit):
                continue
            detection = "hybrid" if (ad_hit and sig_hit) else ("ad" if ad_hit else "signature")
            matched_group = sorted(alert_groups & (ad_groups if ad_hit else sig_groups))[0]
            candidates.append((scenario_name, scfg, detection, matched_group))

        if not candidates:
            self.logger.log("WARNING", "No scenario matched", rule_id=rule_id, rule_groups=sorted(alert_groups))
            return None

        scenario_name, scfg, detection, matched_group = candidates[0]
        if len(candidates) > 1:
            self.logger.log(
                "WARNING", "Multiple scenarios matched by rule_group; using first-listed in ar.yaml",
                rule_id=rule_id, rule_groups=sorted(alert_groups),
                candidates=[c[0] for c in candidates], chosen=scenario_name,
            )

        self.logger.log("INFO", "Scenario identified", scenario=scenario_name, detection=detection,
                         rule_id=rule_id, matched_by="rule_group", matched_group=matched_group)
        return {"name": scenario_name, "detection": detection, "config": scfg,
                "alert": alert, "matched_by": "rule_group", "matched_group": matched_group}


class OpenSearchClient:
    def __init__(self, logger: Logger):
        self.logger = logger
        self.url = os.environ.get("OS_URL", "https://localhost:9200").rstrip("/")
        self.user = os.environ.get("OS_USER", "admin")
        self.password = os.environ.get("OS_PASS", "")
        self.verify = _parse_bool(os.environ.get("OS_VERIFY_SSL", "false"), False)
        self.indices = os.environ.get("OS_INDEXES", "wazuh-alerts-*,wazuh-archives-*")

        try:
            import requests
            self._requests = requests
            self._ready = True
            self.logger.log("INFO", "OpenSearch requests client ready", url=self.url, indices=self.indices)
        except Exception as e:
            self._requests = None
            self._ready = False
            self.logger.log("WARNING", "OpenSearch unavailable", error=str(e))

    def search(self, indices: str, body: dict):
        try:
            url = f"{self.url}/{indices}/_search"
            headers = {"Content-Type": "application/json"}
            auth = (self.user, self.password) if self.user else None
            r = self._requests.post(url, headers=headers, data=json.dumps(body), auth=auth, verify=self.verify, timeout=30)
            r.raise_for_status()
            hits = (((r.json() or {}).get("hits") or {}).get("hits") or [])
            return [h.get("_source") or {} for h in hits]
        except Exception as e:
            self.logger.log("ERROR", "OpenSearch query failed", error=str(e))
            return []


class IOCExtractor:
    def __init__(self):
        self.ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        self.domain_re = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
        self._file_ext_blocklist = {
            "pid", "py", "pyc", "log", "json", "temp", "sh", "xml",
            "conf", "yaml", "yml", "gz", "tar", "zip", "state", "task",
            "legacy", "cpython-310",
        }
        self.md5_re = re.compile(r"\b[a-fA-F0-9]{32}\b")
        self.sha1_re = re.compile(r"\b[a-fA-F0-9]{40}\b")
        self.sha256_re = re.compile(r"\b[a-fA-F0-9]{64}\b")

    def extract(self, alert: dict, events: list) -> dict:
        out = {
            "ip": set(), "user": set(), "domain": set(),
            "hash": set(), "service": set(),
            "country": set(), "asn": set(), "agent": set(),
        }
        self._extract_from_object(alert, out)
        agent_name = origin_agent(alert)[1]
        if agent_name:
            out["agent"].add(agent_name)
        for ev in events:
            self._extract_from_object(ev, out)
        return {k: sorted([x for x in v if _safe_str(x).strip()]) for k, v in out.items()}

    def _extract_from_object(self, obj: dict, out: dict):
        data = obj.get("data") or {}

        for k in ("srcip", "dstip"):
            v = data.get(k) or obj.get(k)
            if v:
                out["ip"].add(_safe_str(v))

        for k in ("dstuser", "srcuser", "user", "username"):
            v = data.get(k) or obj.get(k)
            if v:
                out["user"].add(_safe_str(v))

        for k in ("service", "app", "program", "program_name", "process", "proc", "command"):
            v = data.get(k) or obj.get(k)
            if v:
                out["service"].add(_safe_str(v))

        country = _safe_str(data.get("radar_country")).strip()
        if country:
            out["country"].add(country)
        asn = _safe_str(data.get("radar_asn")).strip()
        if asn:
            out["asn"].add(asn)

        for k in ("md5", "sha1", "sha256", "hash", "file_hash"):
            v = _safe_str(data.get(k)).strip()
            if v:
                out["hash"].add(v)

        full_log = _safe_str(obj.get("full_log"))
        if full_log:
            for ip in self.ip_re.findall(full_log):
                out["ip"].add(ip)
            for dom in self.domain_re.findall(full_log):
                if not self.ip_re.fullmatch(dom):
                    tld = dom.rsplit(".", 1)[-1].lower()
                    if tld not in self._file_ext_blocklist and "/" not in dom:
                        out["domain"].add(dom)


def _alert_users(alert: dict) -> list:
    """Users named by the alert itself. Context events cover every log on the
    agent in the window, so their users are not the alert's subject."""
    return IOCExtractor().extract(alert or {}, [])["user"]


class BaseScenario:
    def __init__(self, logger: Logger, os_client: OpenSearchClient):
        self.logger = logger
        self.os = os_client
        self.iocs = IOCExtractor()
        self.context_query_attempts = max(1, int(os.environ.get("AR_CONTEXT_QUERY_ATTEMPTS", "4")))
        self.context_query_retry_seconds = _to_float(os.environ.get("AR_CONTEXT_QUERY_RETRY_SECONDS"), 1.5)

    def resolve_time_window(self, scenario: dict):
        alert = scenario["alert"]
        scfg = scenario["config"] or {}
        detection = scenario["detection"] or "signature"

        delta_ad = int(scfg.get("delta_ad_minutes", "10"))
        delta_sig = int(scfg.get("delta_signature_minutes", "1"))

        t_end = _parse_iso(alert.get("timestamp"))
        if not t_end:
            return None, None

        if detection == "ad":
            t_start = t_end - timedelta(minutes=delta_ad)
        else:
            t_start = t_end - timedelta(minutes=delta_sig)

        return t_start, t_end

    def resolve_effective_agent_name(self, scenario: dict, context_events: list):
        detection = _safe_str(scenario.get("detection")).strip()
        if detection != "ad":
            return origin_agent(scenario["alert"])[1]
        return None

    def resolve_effective_agent_id(self, scenario: dict, context_events: list, effective_agent_name: str) -> str:
        """Wazuh agent id of the effective agent, when it is known from the alert
        or the context events; "" lets the executor look the name up instead."""
        if not effective_agent_name:
            return ""
        for obj in [scenario.get("alert")] + list(context_events or []):
            o_id, o_name = origin_agent(obj or {})
            if o_name == effective_agent_name and o_id:
                return o_id
        return ""

    def build_filters(self, t_start: datetime, t_end: datetime, effective_agent_name: str):
        filters = [{"range": {"@timestamp": {"gte": t_start.isoformat(), "lte": t_end.isoformat()}}}]
        if effective_agent_name:
            filters.append({"term": {"agent.name": effective_agent_name}})
        return filters

    def build_query(self, filters: list):
        return {
            "size": 1000,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": filters}},
        }

    def collect_context(self, scenario: dict):
        alert = scenario["alert"]
        t_start, t_end = self.resolve_time_window(scenario)
        if not t_start or not t_end:
            raise ValueError("Missing/invalid alert timestamp; cannot build context window")

        effective_agent = self.resolve_effective_agent_name(scenario, [])
        events = self._query_events_with_retry(scenario, t_start, t_end, effective_agent)

        iocs = self.iocs.extract(alert, events)
        resolved_effective_agent = self.resolve_effective_agent_name(scenario, events)
        resolved_effective_agent_id = self.resolve_effective_agent_id(scenario, events, resolved_effective_agent)
        window = {"start": t_start.isoformat(), "end": t_end.isoformat()}
        self.logger.log_debug("INFO", "Events", events=events, iocs=iocs)
        return {"events": events, "event_count": len(events), "iocs": iocs, "window": window,
                "effective_agent": resolved_effective_agent, "effective_agent_id": resolved_effective_agent_id}

    def _query_events_with_retry(self, scenario: dict, t_start: datetime, t_end: datetime, effective_agent: str) -> list:
        for attempt in range(1, self.context_query_attempts + 1):
            q = self.build_query(self.build_filters(t_start, t_end, effective_agent))
            raw = self.os.search(self.os.indices, q)
            self.logger.log("INFO", "Context query attempt", attempt=attempt, query="agent.name",
                             agent=effective_agent, hits=len(raw))

            if not raw and effective_agent:
                filters_kw = [
                    {"range": {"@timestamp": {"gte": t_start.isoformat(), "lte": t_end.isoformat()}}},
                    {"term": {"agent.name.keyword": effective_agent}},
                ]
                q2 = self.build_query(filters_kw)
                raw = self.os.search(self.os.indices, q2)
                self.logger.log("INFO", "Context query attempt", attempt=attempt, query="agent.name.keyword",
                                 agent=effective_agent, hits=len(raw))

            if raw:
                return raw

            if attempt < self.context_query_attempts:
                time.sleep(self.context_query_retry_seconds)

        self.logger.log(
            "WARNING", "Context query returned no events after retries",
            attempts=self.context_query_attempts, agent=effective_agent,
            window_start=t_start.isoformat(), window_end=t_end.isoformat(),
        )
        return []

    SOURCE_IP_FIELDS = ("srcip",)
    _dotted_get = staticmethod(_dotted_get)

    def _resolve_ip_from_data(self, data: dict) -> str:
        for field in self.SOURCE_IP_FIELDS:
            value = _safe_str(self._dotted_get(data, field)).strip()
            if value:
                return value
        return ""

    def resolve_target_ip(self, scenario: dict, context: dict):
        alert = scenario.get("alert") or {}
        ip = self._resolve_ip_from_data(alert.get("data") or {})
        return ip or None

    def resolve_ad_scores(self, scenario: dict):
        data = scenario["alert"].get("data") or {}
        grade = data.get("anomaly_grade")
        confidence = data.get("anomaly_confidence")

        if grade is None or confidence is None:
            raise ValueError("Missing anomaly_grade/anomaly_confidence for AD detection")

        grade_float = _to_float(grade, None)
        confidence_float = _to_float(confidence, None)

        if grade_float is None or confidence_float is None:
            raise ValueError("Invalid anomaly_grade/anomaly_confidence (not numeric)")

        return grade_float, confidence_float

    def build_analyze_payload(self, scenario: dict, context: dict) -> dict:
        alert = scenario["alert"]
        return {
            "target_host": _safe_str(context.get("effective_agent")).strip() or origin_agent(alert)[1],
            "timestamp": _safe_str(alert.get("timestamp")),
        }

    def build_display_extras(self, scenario: dict, context: dict) -> dict:
        return {}


class GeoipDetection(BaseScenario):
    pass


class SuspiciousLogin(BaseScenario):
    """The off-hour detector is per user (entity = username), so an AD alert's
    context is that user's events on any agent, not the webhook agent's logs."""

    USER_FIELDS = ("data.dstuser", "data.srcuser", "data.user", "data.username")

    def __init__(self, logger, os_client):
        super().__init__(logger, os_client)
        self._ad_user = ""

    @staticmethod
    def ad_user(scenario: dict) -> str:
        if scenario.get("detection") != "ad":
            return ""
        return _safe_str(((scenario.get("alert") or {}).get("data") or {}).get("entity_keyword")).strip()

    def collect_context(self, scenario: dict):
        self._ad_user = self.ad_user(scenario)
        try:
            return super().collect_context(scenario)
        finally:
            self._ad_user = ""

    def build_filters(self, t_start: datetime, t_end: datetime, effective_agent_name: str):
        filters = super().build_filters(t_start, t_end, effective_agent_name)
        if self._ad_user:
            should = [{"term": {f: self._ad_user}} for f in self.USER_FIELDS]
            should += [{"term": {f"{f}.keyword": self._ad_user}} for f in self.USER_FIELDS]
            filters.append({"bool": {"should": should, "minimum_should_match": 1}})
        return filters

    def resolve_effective_agent_name(self, scenario: dict, context_events: list):
        if scenario.get("detection") != "ad":
            return super().resolve_effective_agent_name(scenario, context_events)
        webhook_agent, _ = AdAlertOrigin.expected()
        counts = {}
        for ev in context_events or []:
            name = origin_agent(ev)[1]
            if name and name != webhook_agent:
                counts[name] = counts.get(name, 0) + 1
        return max(sorted(counts), key=counts.get) if counts else None

    def build_analyze_payload(self, scenario: dict, context: dict) -> dict:
        alert = scenario["alert"]
        iocs = context.get("iocs") or {}
        ad_user = self.ad_user(scenario)
        users = _alert_users(alert) or ([ad_user] if ad_user else []) or iocs.get("user") or []
        return {
            "title":       "RADAR: suspicious login attempts",
            "username":    users[0] if users else None,
            "target_host": _safe_str(context.get("effective_agent")).strip() or origin_agent(alert)[1],
            "src_ips":     iocs.get("ip") or [],
            "timestamp":   _safe_str(alert.get("timestamp")),
        }


class LogVolume(BaseScenario):
    def resolve_time_window(self, scenario: dict):
        alert = scenario["alert"]
        data = alert.get("data") or {}
        ps = _parse_iso(data.get("period_start"))
        pe = _parse_iso(data.get("period_end"))
        if not (ps and pe):
            return super().resolve_time_window(scenario)
        scfg = scenario.get("config") or {}
        delta = timedelta(minutes=max(1, int(scfg.get("delta_ad_minutes", 10))))
        alert_ts = _parse_iso(alert.get("timestamp"))
        cps, cpe = ps, pe
        if alert_ts and cpe > alert_ts:
            cpe = alert_ts
        if cpe - cps > delta:
            cps = cpe - delta
        if cps >= cpe:
            self.logger.log("WARNING", "AD period unusable; using default window",
                            period_start=_safe_str(data.get("period_start")),
                            period_end=_safe_str(data.get("period_end")))
            return super().resolve_time_window(scenario)
        if (cps, cpe) != (ps, pe):
            self.logger.log("INFO", "AD period clamped", requested_start=ps.isoformat(),
                            requested_end=pe.isoformat(), start=cps.isoformat(), end=cpe.isoformat())
        return cps, cpe

    def resolve_effective_agent_name(self, scenario: dict, context_events: list) -> str:
        data = scenario["alert"].get("data") or {}
        entity = _safe_str(data.get("entity_keyword")).strip()
        if entity:
            return entity
        return super().resolve_effective_agent_name(scenario, context_events)


class LinuxResourceUtilization(LogVolume):
    pass


class ScanningDetection(BaseScenario):
    SOURCE_IP_FIELDS = ("src_ip",)

    def __init__(self, logger, os_client):
        super().__init__(logger, os_client)
        self._trusted_proxies = []

    def _set_trusted_proxies(self, scenario: dict) -> None:
        nets = []
        for entry in (scenario.get("config") or {}).get("trusted_proxies") or []:
            try:
                nets.append(ipaddress.ip_network(_safe_str(entry).strip(), strict=False))
            except ValueError:
                self.logger.log("WARNING", "Ignoring invalid trusted_proxies entry", entry=_safe_str(entry))
        self._trusted_proxies = nets

    def _is_trusted_proxy(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(_safe_str(ip).strip())
        except ValueError:
            return False
        return any(addr.version == n.version and addr in n for n in self._trusted_proxies)

    def _resolve_ip_from_data(self, data: dict) -> str:
        peer = _safe_str(self._dotted_get(data, "src_ip")).strip()
        xff = _safe_str(self._dotted_get(data, "http.xff")).strip()
        if xff and peer and self._is_trusted_proxy(peer):
            for hop in reversed([h.strip() for h in xff.split(",") if h.strip()]):
                try:
                    ipaddress.ip_address(hop)
                except ValueError:
                    break
                if not self._is_trusted_proxy(hop):
                    return hop
        return peer

    def resolve_target_ip(self, scenario: dict, context: dict):
        self._set_trusted_proxies(scenario)
        return super().resolve_target_ip(scenario, context)

    def _extract_http_fields(self, events: list) -> dict:
        src_ips, uris, methods, agents = set(), set(), set(), set()
        target_host = None
        for ev in events:
            data = ev.get("data") or {}
            ip = self._resolve_ip_from_data(data)
            if ip:
                src_ips.add(ip)
            v = _safe_str(self._dotted_get(data, "http.url")).strip()
            if v:
                uris.add(v)
            v = _safe_str(self._dotted_get(data, "http.http_method")).strip()
            if v:
                methods.add(v)
            v = _safe_str(self._dotted_get(data, "http.http_user_agent")).strip()
            if v:
                agents.add(v)
            if not target_host:
                v = _safe_str(self._dotted_get(data, "http.hostname")).strip()
                if v:
                    target_host = v
        return {
            "src_ip": sorted(src_ips), "uri": sorted(uris),
            "http_method": sorted(methods), "user_agent": sorted(agents),
            "target_host": target_host,
        }

    def build_analyze_payload(self, scenario: dict, context: dict) -> dict:
        self._set_trusted_proxies(scenario)
        alert = scenario["alert"]
        events = context.get("events") or []
        fields = self._extract_http_fields(events)

        src_ip = fields["src_ip"]
        if not src_ip:
            target_ip = self.resolve_target_ip(scenario, context)
            if target_ip:
                src_ip = [target_ip]

        chain = []
        for ev in sorted(events, key=lambda e: _safe_str(e.get("timestamp"))):
            rule = ev.get("rule") or {}
            rule_id = rule.get("id")
            rule_desc = _safe_str(rule.get("description")).strip()
            if rule_id is None or not rule_desc:
                continue
            try:
                chain.append((int(rule_id), rule_desc))
            except (TypeError, ValueError):
                continue

        fallback_host = _safe_str((alert.get("agent") or {}).get("name")).strip()
        return {
            "src_ip":          src_ip,
            "uri":             fields["uri"],
            "user_agents":     fields["user_agent"],
            "http_method":     fields["http_method"] or None,
            "target_host":     fields["target_host"] or fallback_host or None,
            "timestamp":       _safe_str(alert.get("timestamp")),
            "detection_chain": chain or None,
        }

    def build_display_extras(self, scenario: dict, context: dict) -> dict:
        self._set_trusted_proxies(scenario)
        events = context.get("events") or []
        fields = self._extract_http_fields(events)
        src_ip = fields["src_ip"]
        if not src_ip:
            target_ip = self.resolve_target_ip(scenario, context)
            if target_ip:
                src_ip = [target_ip]
        return {
            "scan_src_ip": src_ip,
            "uri":         fields["uri"],
            "http_method": fields["http_method"],
            "user_agent":  fields["user_agent"],
        }


class Registry:
    def __init__(self, logger: Logger, os_client: OpenSearchClient):
        self._default = BaseScenario(logger, os_client)
        self._map = {
            "geoip_detection": GeoipDetection(logger, os_client),
            "suspicious_login": SuspiciousLogin(logger, os_client),
            "log_volume": LogVolume(logger, os_client),
            "linux_resource_utilization": LinuxResourceUtilization(logger, os_client),
            "scanning_detection": ScanningDetection(logger, os_client),
            "default": BaseScenario(logger, os_client),
        }

    def get(self, scenario_name: str):
        return self._map.get(scenario_name, self._default)


class DecipherClient:

    ANALYZE_ENDPOINTS = {
        "suspicious_login": "/api/v1/analyze/suspicious_login",
        "scanning_detection": "/api/v1/analyze/suspicious_nt_scanning",
    }
    HEALTH_ENDPOINT = "/health"
    INCIDENT_ENDPOINT = "/api/v1/incident"
    TIER_PRIORITY = {
        1: "priority-level:low",
        2: "priority-level:medium",
        3: "priority-level:high",
    }

    def __init__(self, logger: Logger):
        self.logger = logger
        raw_base_url = os.environ.get("DECIPHER_BASE_URL", "").strip().rstrip("/")
        self.base_url = raw_base_url
        if raw_base_url and not re.match(r"^https?://", raw_base_url, re.IGNORECASE):
            self.base_url = f"http://{raw_base_url}"
            self.logger.log(
                "WARNING", "DECIPHER_BASE_URL missing scheme; assuming http://",
                configured=raw_base_url, using=self.base_url,
            )
        self.verify_ssl = _parse_bool(os.environ.get("DECIPHER_VERIFY_SSL", "false"), False)
        self.timeout = int(os.environ.get("DECIPHER_TIMEOUT_SEC", "30"))
        self._available: Optional[bool] = None

        try:
            import requests
            self._requests = requests
        except ImportError as e:
            self._requests = None
            self.logger.log("ERROR", "requests library unavailable for DecipherClient", error=str(e))

    def _request(self, method: str, path: str, json_data: dict = None) -> dict:
        if not self._requests:
            raise RuntimeError("requests library not available")
        if not self.base_url:
            raise RuntimeError("DECIPHER_BASE_URL not configured")
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        resp = self._requests.request(
            method=method, url=url, json=json_data,
            headers=headers, timeout=self.timeout, verify=self.verify_ssl,
        )
        try:
            resp.raise_for_status()
        except self._requests.exceptions.HTTPError as e:
            raise RuntimeError(f"{e}: {resp.text}") from e
        return resp.json()

    def health_check(self) -> bool:
        if self._available is not None:
            return self._available
        if not self.base_url:
            self.logger.log("WARNING", "DECIPHER_BASE_URL not set; DECIPHER integration disabled")
            self._available = False
            return False
        try:
            self._request("GET", self.HEALTH_ENDPOINT)
            self.logger.log("INFO", "DECIPHER health check passed", url=self.base_url)
            self._available = True
        except Exception as e:
            self.logger.log(
                "WARNING",
                "DECIPHER unavailable; continuing without CTI enrichment and case creation",
                error=str(e),
            )
            self._available = False
        return self._available

    def analyze(self, scenario_name: str, payload: dict) -> dict:
        null_result = {
            "ok": False, "cti_score_T": 0.0, "labels": [],
            "misp_events": [], "identified_scanners": None,
            "case_id": None, "case_url": None, "raw": None,
        }
        endpoint = self.ANALYZE_ENDPOINTS.get(scenario_name)
        if not endpoint:
            self.logger.log(
                "WARNING",
                "No DECIPHER analyze endpoint defined for scenario; skipping CTI enrichment",
                scenario=scenario_name,
            )
            return null_result

        self.logger.log_debug("INFO", "DECIPHER analyze request payload", scenario=scenario_name, endpoint=endpoint, payload=payload)
        try:
            raw = self._request("POST", endpoint, json_data=payload)
            cti_score_T = _to_float(raw.get("severity"), 0.0)
            report = raw.get("report") or {}
            labels = list(report.get("log_summary") or [])
            misp_events = list(report.get("misp_events_found") or [])
            identified_scanners = report.get("identified-scanners")
            if identified_scanners is not None:
                identified_scanners = list(identified_scanners)
            created_case = raw.get("created_case") or {}
            case_id = _safe_str(created_case.get("id"))
            case_url = _safe_str(created_case.get("link"))
            self.logger.log(
                "INFO", "DECIPHER analyze completed",
                scenario=scenario_name, cti_score_T=cti_score_T,
                labels=labels, misp_events=misp_events, identified_scanners=identified_scanners,
                report_keys=sorted(report.keys()),
                case_id=case_id, case_url=case_url,
            )
            return {
                "ok": True, "cti_score_T": cti_score_T, "labels": labels,
                "misp_events": misp_events, "identified_scanners": identified_scanners,
                "case_id": case_id, "case_url": case_url, "raw": raw,
            }
        except Exception as e:
            self.logger.log(
                "ERROR", "DECIPHER analyze failed; using T=0.0, no case created",
                scenario=scenario_name, error=str(e),
            )
            return null_result

    def create_incident(self, decision: dict) -> dict:
        null_result = {"ok": False, "case_id": None, "case_url": None, "raw": None}
        try:
            raw = self._request("POST", self.INCIDENT_ENDPOINT, json_data=self._build_incident_payload(decision))
            case_id = _safe_str(raw.get("id"))
            case_url = _safe_str(raw.get("link"))
            self.logger.log("INFO", "DECIPHER incident created", case_id=case_id, case_url=case_url)
            return {"ok": True, "case_id": case_id, "case_url": case_url, "raw": raw}
        except Exception as e:
            self.logger.log("ERROR", "DECIPHER incident creation failed", error=str(e))
            return null_result

    def _build_incident_payload(self, decision: dict) -> dict:
        scenario = decision["scenario"]
        alert = scenario["alert"]
        risk = decision["risk"]
        ctx = decision["context"]
        cti = decision["cti"]
        rule = alert.get("rule") or {}
        agent = alert.get("agent") or {}
        components = risk.get("components") or {}
        iocs = ctx.get("iocs") or {}

        tier = int(risk["tier"])
        priority_level = self.TIER_PRIORITY.get(tier, "priority-level:low")

        return {
            "priority_level": priority_level,
            "title": self._incident_title(scenario["name"]),
            "description": {
                "source": "RADAR",
                "decision_id": _safe_str(decision.get("decision_id")),
                "timestamp": _safe_str(alert.get("timestamp")),
                "scenario": {
                    "name": scenario["name"],
                    "detection_type": scenario["detection"],
                },
                "agent": {
                    "id": _safe_str(agent.get("id")),
                    "name": _safe_str(agent.get("name")),
                },
                "effective_agent": {
                    "id": _safe_str(ctx.get("effective_agent_id")),
                    "name": _safe_str(ctx.get("effective_agent")),
                },
                "alert": {
                    "id": _safe_str(alert.get("id")),
                    "rule_id": _safe_str(rule.get("id")),
                    "rule_level": int(rule.get("level") or 0),
                    "rule_description": _safe_str(rule.get("description")),
                    "rule_groups": list(rule.get("groups") or []),
                },
                "risk": {
                    "score": round(risk["risk_score"], 6),
                    "tier": tier,
                    "components": {
                        "anomaly_component": components.get("anomaly_component", 0.0),
                        "anomaly_intensity_A": components.get("anomaly_intensity_A", 0.0),
                        "anomaly_grade_G": components.get("anomaly_grade", 0.0) or 0.0,
                        "anomaly_confidence_C": components.get("anomaly_confidence", 0.0) or 0.0,
                        "signature_component": components.get("signature_component", 0.0),
                        "signature_risk_S": components.get("signature_risk_S", 0.0),
                        "signature_likelihood_L": components.get("signature_likelihood", 0.0),
                        "signature_impact_I": components.get("signature_impact", 0.0),
                        "cti_component": components.get("cti_component", 0.0),
                        "cti_score_T": components.get("cti_score_T", 0.0),
                    },
                },
                "misp_events": list(cti.get("misp_events") or []),
                "identified_scanners": cti.get("identified_scanners"),
                "iocs": {
                    "ip": list(iocs.get("ip") or []),
                    "user": list(iocs.get("user") or []),
                    "domain": list(iocs.get("domain") or []),
                    "hash": list(iocs.get("hash") or []),
                    "service": list(iocs.get("service") or []),
                    "asn": list(iocs.get("asn") or []),
                    "country": list(iocs.get("country") or []),
                    "agent": list(iocs.get("agent") or []),
                },
                "extras": dict(decision.get("extras") or {}),
            },
        }

    def _incident_title(self, scenario_name: str) -> str:
        titles = {
            "suspicious_login": "RADAR: suspicious login attempts",
            "geoip_detection": "RADAR: suspicious geographic access",
            "log_volume": "RADAR: abnormal log volume",
            "linux_resource_utilization": "RADAR: abnormal CPU/memory utilization",
            "scanning_detection": "RADAR: scanning detected",
            "default": "RADAR: security incident detected",
        }
        return titles.get(scenario_name, f"RADAR: {scenario_name}")


class RiskEngine:
    def __init__(self, logger: Logger):
        self.logger = logger

    def _signature_likelihood(self, cfg: dict, alert: dict) -> float:
        likelihood_cfg = cfg.get("signature_likelihood", 0.0)

        if isinstance(likelihood_cfg, (int, float)):
            return _to_float(likelihood_cfg, 0.0)

        if not isinstance(likelihood_cfg, list):
            return 0.0

        rule = alert.get("rule") or {}
        rule_id = _safe_str(rule.get("id")).strip()
        rule_groups = {_safe_str(g).strip().lower() for g in (rule.get("groups") or []) if _safe_str(g).strip()}

        for item in likelihood_cfg:
            if not isinstance(item, dict):
                continue

            raw_ids = item.get("rule_id")
            if isinstance(raw_ids, list):
                ids = [_safe_str(x).strip() for x in raw_ids]
            elif raw_ids is not None:
                ids = [_safe_str(raw_ids).strip()]
            else:
                ids = []

            raw_groups = item.get("rule_group")
            if isinstance(raw_groups, list):
                groups = {_safe_str(x).strip().lower() for x in raw_groups}
            elif raw_groups is not None:
                groups = {_safe_str(raw_groups).strip().lower()}
            else:
                groups = set()

            if rule_id and rule_id in ids:
                return _to_float(item.get("weight"), 0.0)
            if groups and (rule_groups & groups):
                return _to_float(item.get("weight"), 0.0)
            if not ids and not groups:
                return _to_float(item.get("weight"), 0.0)

        return 0.0

    def compute(self, scenario: dict, cti_score_T: float, ad_grade: Optional[float], ad_conf: Optional[float],
                fusion: Optional[dict] = None) -> dict:
        cfg = scenario.get("config")
        alert = scenario.get("alert")

        w_ad = _to_float(cfg.get("w_ad"), 0.0)
        w_sig = _to_float(cfg.get("w_sig"), 0.0)
        w_cti = _to_float(cfg.get("w_cti"), 0.0)

        # Compute A (anomaly intensity): A = G x C
        if ad_grade is not None and ad_conf is not None:
            A = ad_grade * ad_conf
            ad_component = A * w_ad
        else:
            A = 0.0
            ad_component = 0.0

        # Compute S (signature risk): S = L x I, only for an alert that matched a signature rule
        likelihood = 0.0 if scenario.get("detection") == "ad" else self._signature_likelihood(cfg, alert)
        impact = _to_float(cfg.get("signature_impact"), 0.0)
        S = likelihood * impact
        sig_component = S * w_sig

        # Temporal fusion (FusionCorrelator): the term this alert cannot carry is filled
        # with the time-discounted score of the strongest counterpart alert. It can only
        # raise A or S, so with no counterpart the score is exactly the single-alert one.
        fused = None
        if fusion:
            value = max(0.0, min(1.0, _to_float(fusion.get("value"), 0.0)))
            if fusion.get("counterpart") == "ad" and value > A:
                A, ad_component, fused = value, value * w_ad, fusion
            elif fusion.get("counterpart") == "signature" and value > S:
                S, sig_component, fused = value, value * w_sig, fusion

        # Compute T (CTI score): T from DECIPHER analyze endpoint
        T = max(0.0, min(1.0, _to_float(cti_score_T, 0.0)))
        cti_component = T * w_cti

        # Final risk score: R = w_A x A + w_S x S + w_T x T
        risk_0_1 = max(0.0, min(1.0, ad_component + sig_component + cti_component))

        # Determine tier
        t1_min, t1_max, t2_max = _get_tier_boundaries(cfg)
        if risk_0_1 < t1_min:
            tier = 0
        elif risk_0_1 < t1_max:
            tier = 1
        elif risk_0_1 < t2_max:
            tier = 2
        else:
            tier = 3

        components = {
            "anomaly_component": round(ad_component, 6),
            "anomaly_intensity_A": round(A, 6),
            "anomaly_grade": None if ad_grade is None else round(ad_grade, 6),
            "anomaly_confidence": None if ad_conf  is None else round(ad_conf,  6),
            "signature_component": round(sig_component, 6),
            "signature_risk_S": round(S, 6),
            "signature_likelihood": round(likelihood, 6),
            "signature_impact": round(impact, 6),
            "cti_component": round(cti_component, 6),
            "cti_score_T": round(T, 6),
            "risk_score": round(risk_0_1, 6),
        }
        if fused:
            components["fusion"] = fused

        out = {"risk_score": risk_0_1, "tier": tier, "components": components}
        self.logger.log("INFO", "Risk computed", risk_score=risk_0_1, tier=tier)
        return out


class EmailNotifier:
    def __init__(self, logger: Logger):
        self.logger = logger
        self.host = os.environ.get("SMTP_HOST", "smtp.office365.com")
        self.port = int(os.environ.get("SMTP_PORT", "587"))
        self.user = os.environ.get("SMTP_USER", "")
        self.password = os.environ.get("SMTP_PASS", "")
        self.mail_from = os.environ.get("EMAIL_FROM", self.user)
        self.mail_to = os.environ.get("EMAIL_TO", "")
        self.starttls = _parse_bool(os.environ.get("SMTP_STARTTLS", "yes"), True)

    def send(self, decision: dict) -> bool:
        if not self.user or not self.mail_to:
            self.logger.log("WARNING", "Email not configured")
            return False

        subject = self._build_subject(decision)
        body = self._build_body(decision)

        try:
            msg = MIMEMultipart()
            msg["From"] = self.mail_from
            msg["To"] = self.mail_to
            msg["Subject"] = subject
            msg.attach(MIMEText(body, "plain", "utf-8"))

            server = smtplib.SMTP(self.host, self.port, timeout=30)
            server.ehlo()
            if self.starttls:
                ctx = ssl.create_default_context()
                server.starttls(context=ctx)
                server.ehlo()
            if self.user and self.password:
                server.login(self.user, self.password)
            server.send_message(msg)
            server.quit()

            self.logger.log("INFO", "Email sent", to=self.mail_to)
            return True
        except Exception as e:
            self.logger.log("ERROR", "Email failed", error=str(e))
            return False

    def _build_subject(self, decision: dict) -> str:
        scenario_name = decision["scenario"]["name"]
        return f"[RADAR] {scenario_name}"

    def _build_body(self, decision: dict) -> str:
        scenario = decision["scenario"]
        alert = scenario["alert"]
        rule = alert.get("rule") or {}
        agent = alert.get("agent") or {}
        risk = decision["risk"]
        ctx = decision["context"]
        cti = decision["cti"]

        identified_scanners = cti.get("identified_scanners")
        if identified_scanners is None:
            identified_scanners_display = "not searched"
        elif not identified_scanners:
            identified_scanners_display = "(none)"
        else:
            identified_scanners_display = ", ".join(identified_scanners)

        lines = [
            f"Scenario: {scenario['name']}",
            f"Detection: {scenario['detection']}",
            f"Matched by: {scenario.get('matched_by', '')} {scenario.get('matched_group') or ''}".strip(),
            "",
            f"Timestamp: {alert.get('timestamp', '')}",
            f"Effective agent: {ctx.get('effective_agent', '')}" + (f" (id={ctx.get('effective_agent_id')})" if ctx.get("effective_agent_id") else ""),
            f"Alert agent: {agent.get('name', '')} (id={agent.get('id', '')})",
            f"Rule: {rule.get('id', '')} - {rule.get('description', '')}",
            f"Level: {rule.get('level', '')}",
            f"Groups: {', '.join(rule.get('groups') or [])}",
            "",
            f"Risk score: {risk['risk_score']}",
            f"Tier: {risk['tier']}",
            f"Components: {json.dumps(risk.get('components', {}), ensure_ascii=False)}",
            "",
            f"CTI score (T): {(risk.get('components') or {}).get('cti_score_T', 0.0)}",
            f"CTI labels: {', '.join(cti.get('labels') or [])}",
            f"Identified scanners: {identified_scanners_display}",
            "",
            f"Context window: {json.dumps(ctx.get('window', {}), ensure_ascii=False)}",
            f"Context events: {ctx.get('event_count', 0)}",
            f"IOCs: {json.dumps(ctx.get('iocs', {}), ensure_ascii=False)}",
            "",
        ]

        extras = decision.get("extras") or {}
        if any(extras.values()):
            lines += [f"Scenario details: {json.dumps(extras, ensure_ascii=False)}", ""]

        incident = decision.get("incident") or {}
        case_id = _safe_str(incident.get("case_id"))
        case_url = _safe_str(incident.get("case_url"))
        if case_id and case_url:
            lines += [
                f"FlowIntel case: {case_id}",
                f"Case URL: {case_url}",
                "",
            ]

        lines.append(f"Decision id: {decision.get('decision_id', '')}")
        return "\n".join(lines)


class WazuhApiClient:
    def __init__(self, logger: Logger):
        self.logger = logger
        self.base_url = os.environ.get("WAZUH_API_URL", "")
        self.user = os.environ.get("WAZUH_AUTH_USER", "")
        self.password = os.environ.get("WAZUH_AUTH_PASS", "")
        self.verify_ssl = _parse_bool(os.environ.get("WAZUH_VERIFY_SSL", "false"), False)
        self.timeout = int(os.environ.get("WAZUH_TIMEOUT_SEC", "30"))
        self._token = None

        try:
            import requests
            self._requests = requests
        except Exception:
            self._requests = None

    def _authenticate(self):
        if self._token:
            return self._token
        url = f"{self.base_url}/security/user/authenticate"
        params = {"raw": "true"}
        r = self._requests.post(url, auth=(self.user, self.password), params=params, verify=self.verify_ssl, timeout=self.timeout)
        r.raise_for_status()
        token = _safe_str(r.text).strip()
        if not token:
            raise ValueError("Wazuh API token empty")
        self._token = token
        self.logger.log("INFO", "Wazuh API authenticated")
        return token

    def send_active_response(self, agent_id: str, command: str, args: list, alert_data: dict):
        token = self._authenticate()
        url = f"{self.base_url}/active-response"
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        params = {"agents_list": agent_id, "wait_for_complete": "true"}
        payload = {"command": command, "arguments": args, "alert": {"data": alert_data}}
        r = self._requests.put(url, headers=headers, params=params, data=json.dumps(payload), verify=self.verify_ssl, timeout=self.timeout)
        r.raise_for_status()
        resp = r.json()
        self.logger.log("INFO", "Wazuh Active Response dispatched", agent_id=agent_id, command=command, args=args)
        return resp

    def get_agent_id_by_name(self, agent_name: str):
        agent_name = _safe_str(agent_name).strip()
        if not agent_name:
            return None

        token = self._authenticate()
        url = f"{self.base_url}/agents"
        headers = {"Authorization": f"Bearer {token}"}
        params = {"search": agent_name}
        r = self._requests.get(url, headers=headers, params=params, verify=self.verify_ssl, timeout=self.timeout)
        r.raise_for_status()

        data = r.json().get("data")
        if isinstance(data, dict) and "affected_items" in data:
            items = data.get("affected_items") or []
        elif isinstance(data, list):
            items = data
        else:
            items = []

        if not items:
            return None

        # "search" is a substring match: pick the exact name, never just the first hit
        # (web01 must not resolve to web011).
        for item in items:
            item = item or {}
            if _safe_str(item.get("name")).strip() == agent_name:
                return _safe_str(item.get("id")).strip() or None
        return None


class ActionPlanner:
    def __init__(self, logger: Logger):
        self.logger = logger

    def plan(self, decision: dict) -> dict:
        scenario = decision["scenario"]
        risk = decision["risk"]
        scfg = scenario["config"] or {}
        tier = int(risk["tier"])
        allow_mitigation = bool(scfg.get("allow_mitigation", False))

        planned = {"notify_email": tier >= 1, "mitigations": [], "withheld_reason": None}

        would_be_mitigations = []
        if tier == 2:
            would_be_mitigations = [str(x) for x in (scfg.get("mitigations_tier2") or [])]
        elif tier == 3:
            would_be_mitigations = [str(x) for x in (scfg.get("mitigations_tier3") or [])]

        if allow_mitigation:
            planned["mitigations"] = would_be_mitigations

        if not planned["mitigations"]:
            if not allow_mitigation:
                planned["withheld_reason"] = "mitigation_disabled"
            elif not would_be_mitigations:
                planned["withheld_reason"] = "tier_out_of_mitigation_range"

        self.logger.log("INFO", "Actions planned", tier=tier, allow_mitigation=allow_mitigation, mitigations=planned["mitigations"], would_be_mitigations=would_be_mitigations, withheld_reason=planned["withheld_reason"])
        return planned


class AllowlistDecision:
    """Outcome of the allowlist check for one target."""

    ALLOWED = "allowed"
    DECLINED = "declined"

    REASON_ALLOWLIST = "allowlist"
    REASON_UNREADABLE = "allowlist_unreadable"

    def __init__(self, outcome: str, reason: Optional[str] = None, error: str = ""):
        self.outcome = outcome
        self.reason = reason
        self.error = error

    @property
    def allowed(self) -> bool:
        return self.outcome == self.ALLOWED


class AllowlistGuard:
    """Enforced only here, not in detection rules; an allowlisted source
    still alerts. Unreadable is treated the same as allowlisted-declined,
    fail-closed, since a missed block is recoverable and a bad one isn't."""

    def __init__(self, logger: Logger, path: Optional[Path]):
        self.logger = logger
        self.path = path

    @staticmethod
    def _parse_cdb(text: str) -> set:
        keys = set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key = line.split(":", 1)[0].strip()
            if key:
                keys.add(key)
        return keys

    def check(self, target: str) -> AllowlistDecision:
        if not self.path:
            return AllowlistDecision(AllowlistDecision.ALLOWED)

        try:
            text = self.path.read_text(encoding="utf-8")
        except Exception as e:
            self.logger.log("ERROR", "Allowlist unreadable; declining active response",
                             file=str(self.path), error=str(e))
            return AllowlistDecision(AllowlistDecision.DECLINED, AllowlistDecision.REASON_UNREADABLE, str(e))

        if _safe_str(target).strip() in self._parse_cdb(text):
            self.logger.log("INFO", "Target is an authorized source; declining active response",
                             target=target, file=str(self.path))
            return AllowlistDecision(AllowlistDecision.DECLINED, AllowlistDecision.REASON_ALLOWLIST)

        return AllowlistDecision(AllowlistDecision.ALLOWED)


class AuditLog:
    """Writes one JSON entry per AR decision into active-responses.log,
    using the same line shape native AR scripts use, so it decodes via
    Wazuh's shipped ar_log_json decoder (rule 650) with no custom file."""

    RESULT_EXECUTED = "executed"
    RESULT_DECLINED = "declined"

    def __init__(self, logger: Logger, path: Path, ar_name: str = "active-response/bin/radar_ar.py"):
        self.logger = logger
        self.path = path
        self.ar_name = ar_name

    def write(self, *, decision_id: str, rule_id: str, source_ip: str, action: str,
              tier: int, result: str, reason: Optional[str] = None, **extra) -> None:
        entry = {
            "decision_id": _safe_str(decision_id),
            "rule_id": _safe_str(rule_id),
            "source_ip": _safe_str(source_ip),
            "action": _safe_str(action),
            "tier": int(tier),
            "result": _safe_str(result),
        }
        if reason:
            entry["reason"] = _safe_str(reason)
        for k, v in extra.items():
            if v not in (None, ""):
                entry[k] = v

        ts = _utc_now().strftime("%Y/%m/%d %H:%M:%S")
        line = f"{ts} {self.ar_name}: " + json.dumps(entry, separators=(",", ":"), ensure_ascii=False)
        try:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception as e:
            self.logger.log("ERROR", "Audit entry write failed", file=str(self.path), error=str(e))


class ActionExecutor:
    def __init__(self, logger: Logger, wazuh_api: WazuhApiClient,
                 guard: Optional[AllowlistGuard] = None,
                 audit: Optional[AuditLog] = None,
                 never_block: Optional[NeverBlock] = None):
        self.logger = logger
        self.wazuh_api = wazuh_api
        self.guard = guard
        self.audit = audit
        self.never_block = never_block or NeverBlock(logger, use_env=False)
        self.last_refusal = None

    def _ip_target_ok(self, command: str, ip: str, ipv4_only: bool = False) -> bool:
        ip = _safe_str(ip).strip()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            self.last_refusal = "invalid_target"
            self.logger.log("WARNING", "Mitigation target is not an IP address; refusing", command=command, target=ip)
            return False
        if ipv4_only and addr.version != 4:
            self.last_refusal = "invalid_target"
            return False
        if self.never_block.contains(ip):
            self.last_refusal = "never_block"
            self.logger.log("WARNING", "Mitigation target is on the never_block list; refusing",
                            command=command, target=ip)
            return False
        return True

    def execute(self, decision: dict, planned: dict) -> dict:
        results = {"mitigations": [], "allowlist": None}

        rule_id = _safe_str((decision["scenario"]["alert"].get("rule") or {}).get("id"))
        tier = int((decision.get("risk") or {}).get("tier") or 0)
        decision_id = _safe_str(decision.get("decision_id"))
        target = _safe_str(decision.get("target_ip"))

        mitigations = planned.get("mitigations") or []
        self.last_refusal = None

        # Nothing planned: still a decision, so still an audit entry.
        if not mitigations:
            self._audit(decision_id=decision_id, rule_id=rule_id, source_ip=target,
                        action="none", tier=tier, result=AuditLog.RESULT_DECLINED,
                        reason=planned.get("withheld_reason") or "no_mitigation_configured")
            return results

        # Allowlist is checked once per decision, before anything is dispatched.
        guard_decision = self.guard.check(target) if self.guard else AllowlistDecision(AllowlistDecision.ALLOWED)
        results["allowlist"] = guard_decision.outcome

        if not guard_decision.allowed:
            extra = {}
            if guard_decision.reason == AllowlistDecision.REASON_UNREADABLE:
                extra = {
                    "allowlist_path": str(self.guard.path) if self.guard else "",
                    "error": guard_decision.error,
                }
            for cmd in mitigations:
                self._audit(decision_id=decision_id, rule_id=rule_id, source_ip=target,
                            action=cmd, tier=tier, result=AuditLog.RESULT_DECLINED,
                            reason=guard_decision.reason, **extra)
            results["declined_reason"] = guard_decision.reason
            return results

        for cmd in mitigations:
            executed = self._execute_mitigation(decision, cmd)
            for res in executed:
                results["mitigations"].append(res)
                self._audit(
                    decision_id=decision_id, rule_id=rule_id,
                    source_ip=(res.get("args") or [target])[0],
                    action=cmd, tier=tier,
                    result=(AuditLog.RESULT_DECLINED if res.get("error") else AuditLog.RESULT_EXECUTED),
                    reason=("dispatch_failed" if res.get("error") else None),
                    error=res.get("error"),
                )
            if not executed:
                self._audit(decision_id=decision_id, rule_id=rule_id, source_ip=target,
                            action=cmd, tier=tier, result=AuditLog.RESULT_DECLINED,
                            reason=self.last_refusal or "unresolved_target")
        return results

    def _audit(self, **kwargs) -> None:
        if self.audit:
            self.audit.write(**kwargs)

    def _execute_mitigation(self, decision: dict, command: str) -> list:
        scenario = decision["scenario"]
        alert = scenario["alert"]
        context = decision["context"] or {}
        iocs = context.get("iocs") or {}

        agent_id = self._resolve_agent_id(scenario, context)
        if not agent_id:
            self.logger.log("ERROR", "Mitigation skipped, agent_id unresolved", command=command)
            return []

        if command not in SUPPORTED_MITIGATIONS:
            self.logger.log("ERROR", "Mitigation skipped, unsupported command (fix the scenario's mitigations in ar.yaml)",
                            command=command, supported=sorted(SUPPORTED_MITIGATIONS))
            self.last_refusal = "unsupported_mitigation"
            return []

        args_list = self._build_args(command, scenario, iocs, _safe_str(decision.get("target_ip")))
        if not args_list:
            self.logger.log("ERROR", "Mitigation skipped, args unresolved", command=command)
            return []

        out = []
        for args in args_list:
            try:
                alert_data = {"srcip": args[0]} if command == "firewall-drop" else {}
                resp = self.wazuh_api.send_active_response(agent_id, f"!{command}", args, alert_data)
                out.append({"command": command, "agent_id": agent_id, "args": args, "result": resp})
            except Exception as e:
                self.logger.log("ERROR", "Mitigation execution failed", command=command, agent_id=agent_id, error=str(e))
                out.append({"command": command, "agent_id": agent_id, "args": args, "error": str(e)})
        return out

    def _resolve_agent_id(self, scenario: dict, context: dict):
        effective_agent = _safe_str(context.get("effective_agent")).strip()
        effective_agent_id = _safe_str(context.get("effective_agent_id")).strip()
        if effective_agent_id:
            return effective_agent_id
        if effective_agent:
            try:
                resolved = self.wazuh_api.get_agent_id_by_name(effective_agent)
            except Exception as e:
                self.logger.log(
                    "WARNING",
                    "Wazuh API lookup failed for effective agent",
                    effective_agent=effective_agent,
                    error=str(e),
                )
                resolved = None

            if resolved:
                return resolved

        alert_agent = scenario["alert"].get("agent") or {}
        alert_agent_id = _safe_str(alert_agent.get("id")).strip()
        alert_agent_name = _safe_str(alert_agent.get("name")).strip()
        if effective_agent and effective_agent != alert_agent_name:
            # The alert agent is not where the event happened (e.g. the manager
            # for enriched events): acting there would hit the wrong host.
            self.logger.log("ERROR", "Effective agent id unresolved; not falling back to the alert agent",
                            effective_agent=effective_agent, alert_agent_id=alert_agent_id)
            return None
        return alert_agent_id or None

    def _build_args(self, command: str, scenario: dict, iocs: dict, target_ip: str = "") -> list:
        if command == "firewall-drop":
            if target_ip and self._ip_target_ok(command, target_ip):
                return [[_safe_str(target_ip).strip()]]
            if not target_ip:
                self.last_refusal = "no_alert_source_ip"
            return []

        cfg = scenario.get("config") or {}

        if command == "lock_user_linux.sh":
            protected = {"root"} | {_safe_str(u).lower() for u in (cfg.get("protected_users") or [])}
            users = _alert_users(scenario.get("alert") or {})
            if not users:
                self.last_refusal = "no_alert_user"
            return [[u] for u in users
                    if _AR_USERNAME_RE.match(u) and u.lower() not in protected]

        if command == "terminate_service.sh":
            allowed = {_strip_service_suffix(_safe_str(s).strip()) for s in (cfg.get("terminable_services") or [])}
            for svc in iocs.get("service") or []:
                name = _strip_service_suffix(svc)
                if _AR_SERVICE_RE.match(name) and name in allowed:
                    return [[name]]
            if target_ip and _is_remote_ipv4(target_ip) and self._ip_target_ok(command, target_ip, ipv4_only=True):
                return [[_safe_str(target_ip).strip()]]
            if not target_ip:
                self.last_refusal = "no_alert_source_ip"
        return []


class AdAlertOrigin:

    @staticmethod
    def expected():
        agent = _safe_str(os.environ.get("WEBHOOK_AGENT_NAME")).strip() or "ad-webhook"
        location = _safe_str(os.environ.get("AD_ALERTS_LOCATION")).strip() or "/var/log/ad_alerts.log"
        return agent, location

    @staticmethod
    def is_trusted(alert: dict) -> bool:
        exp_agent, exp_location = AdAlertOrigin.expected()
        agent = _safe_str((alert.get("agent") or {}).get("name")).strip()
        location = _safe_str(alert.get("location")).strip()
        return agent == exp_agent and (location == exp_location or location.endswith("->" + exp_location))

    @staticmethod
    def verify(alert: dict, logger) -> bool:
        exp_agent, exp_location = AdAlertOrigin.expected()
        agent = _safe_str((alert.get("agent") or {}).get("name")).strip()
        location = _safe_str(alert.get("location")).strip()
        ok = AdAlertOrigin.is_trusted(alert)
        if not ok:
            logger.log("WARNING", "AD alert rejected: not from the webhook agent's log",
                       agent=agent, location=location,
                       expected_agent=exp_agent, expected_location=exp_location)
        return ok


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


class FusionCorrelator:
    """Temporal fusion of signature and anomaly evidence, opt-in per scenario
    (`fusion:` in ar.yaml).

    The two kinds of alert never arrive together, and either may never come:
    anomaly alerts lag the data they describe by the detector interval, its delay
    and the monitor interval. So nothing waits. On each alert this looks back in
    the alerts index for the other kind on the same entity and returns the
    strongest one, discounted linearly by its time gap (1 inside the anomaly's
    data window, 0 at `window_minutes` from it). Whichever alert arrives second
    gets the combined score. A missing counterpart, or any failure here, means no
    fusion: the score is then exactly the single-alert score. Counterparts only
    contribute to the score; mitigation targets still come from the triggering
    alert alone."""

    DEFAULT_AD_KEYS = ("data.entity_keyword",)
    DEFAULT_SIGNATURE_KEYS = ("agent.name",)
    MAX_HITS = 200

    def __init__(self, logger: Logger, os_client: OpenSearchClient, risk_engine: "RiskEngine"):
        self.logger = logger
        self.os = os_client
        self.risk_engine = risk_engine
        self.indices = _safe_str(os.environ.get("OS_ALERTS_INDEX")).strip() or "wazuh-alerts-*"

    @staticmethod
    def _as_list(v) -> list:
        if v is None:
            return []
        items = v if isinstance(v, list) else [v]
        return [_safe_str(x).strip() for x in items if _safe_str(x).strip()]

    @classmethod
    def settings(cls, scfg: dict) -> Optional[dict]:
        """Validated fusion settings, or None when fusion does not apply."""
        f = (scfg or {}).get("fusion")
        if not isinstance(f, dict) or not _parse_bool(f.get("enabled"), False):
            return None
        ad_ids = ScenarioIdentifier._rule_ids(scfg.get("ad") or {})
        sig_block = scfg.get("signature") or {}
        sig_ids = ScenarioIdentifier._rule_ids(sig_block)
        sig_groups = ScenarioIdentifier._rule_groups(sig_block)
        if not ad_ids or not (sig_ids or sig_groups):
            return None
        if _to_float(scfg.get("w_ad"), 0.0) <= 0.0 or _to_float(scfg.get("w_sig"), 0.0) <= 0.0:
            return None
        window = _to_float(f.get("window_minutes"), 30.0)
        if window <= 0.0:
            return None
        key = f.get("key") if isinstance(f.get("key"), dict) else {}
        return {
            "window": window,
            "lead": max(0.0, _to_float(f.get("ad_lead_minutes"), 0.0)),
            "ad_keys": cls._as_list(key.get("ad")) or list(cls.DEFAULT_AD_KEYS),
            "sig_keys": cls._as_list(key.get("signature")) or list(cls.DEFAULT_SIGNATURE_KEYS),
            "ad_ids": ad_ids, "sig_ids": sig_ids, "sig_groups": sig_groups,
        }

    @staticmethod
    def _values(alert: dict, fields: list) -> list:
        out = []
        for field in fields:
            v = _safe_str(_dotted_get(alert, field)).strip()
            if v and v not in out:
                out.append(v)
        return out

    @staticmethod
    def ad_window(alert: dict):
        """The anomaly's data window: data_start/data_end when the monitor sends
        them, else the monitor's period (later than the data), else the alert time."""
        data = alert.get("data") or {}
        for a, b in (("data_start", "data_end"), ("period_start", "period_end")):
            s, e = _as_utc(_parse_iso(data.get(a))), _as_utc(_parse_iso(data.get(b)))
            if s and e and s <= e:
                return s, e
        t = _as_utc(_parse_iso(alert.get("timestamp")))
        return t, t

    @staticmethod
    def _gap_minutes(t: datetime, start: datetime, end: datetime) -> float:
        if t < start:
            return (start - t).total_seconds() / 60.0
        if t > end:
            return (t - end).total_seconds() / 60.0
        return 0.0

    def _search(self, ids: set, groups: set, key_fields: list, values: list, t_from: datetime, t_to: datetime) -> list:
        rule_should = [{"terms": {"rule.id": sorted(ids)}}] if ids else []
        if groups:
            rule_should.append({"terms": {"rule.groups": sorted(groups)}})
        key_should = []
        for field in key_fields:
            key_should += [{"terms": {field: values}}, {"terms": {f"{field}.keyword": values}}]
        body = {
            "size": self.MAX_HITS,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": [
                {"range": {"@timestamp": {"gte": t_from.isoformat(), "lte": t_to.isoformat()}}},
                {"bool": {"should": rule_should, "minimum_should_match": 1}},
                {"bool": {"should": key_should, "minimum_should_match": 1}},
            ]}},
        }
        return self.os.search(self.indices, body)

    def _best(self, st: dict, hits: list, trigger_id: str, key_fields: list, values: list, score_fn, gap_fn) -> Optional[dict]:
        best, candidates = None, 0
        for hit in hits:
            if trigger_id and _safe_str(hit.get("id")) == trigger_id:
                continue
            # Re-check the key here: the index mapping decides how `terms` matches.
            if not set(self._values(hit, key_fields)) & set(values):
                continue
            scored = score_fn(hit)
            if scored is None:
                continue
            raw, extra = scored
            gap = gap_fn(hit)
            if gap is None:
                continue
            weight = max(0.0, 1.0 - gap / st["window"])
            if weight <= 0.0 or raw <= 0.0:
                continue
            candidates += 1
            value = raw * weight
            if best is None or value > best["value"]:
                best = dict(extra, value=round(value, 6), raw_score=round(raw, 6), weight=round(weight, 6),
                            gap_minutes=round(gap, 3), alert_id=_safe_str(hit.get("id")),
                            rule_id=_safe_str((hit.get("rule") or {}).get("id")),
                            timestamp=_safe_str(hit.get("timestamp")))
        if best:
            best["candidates"] = candidates
        return best

    def _ad_score(self, hit: dict):
        if not AdAlertOrigin.is_trusted(hit):
            return None
        data = hit.get("data") or {}
        g, c = _to_float(data.get("anomaly_grade"), None), _to_float(data.get("anomaly_confidence"), None)
        if g is None or c is None:
            return None
        g, c = max(0.0, min(1.0, g)), max(0.0, min(1.0, c))
        return g * c, {"anomaly_grade": round(g, 6), "anomaly_confidence": round(c, 6)}

    def correlate(self, scenario: dict) -> Optional[dict]:
        scfg = scenario.get("config") or {}
        detection = scenario.get("detection")
        st = self.settings(scfg)
        if not st or detection not in ("ad", "signature"):
            return None
        alert = scenario.get("alert") or {}
        trigger_id = _safe_str(alert.get("id"))
        window = timedelta(minutes=st["window"])
        lead = timedelta(minutes=st["lead"])

        if detection == "signature":
            t = _as_utc(_parse_iso(alert.get("timestamp")))
            values = self._values(alert, st["sig_keys"])
            if not t or not values:
                return None
            hits = self._search(st["ad_ids"], set(), st["ad_keys"], values, t - window - lead, t + window)

            def gap(hit):
                s, e = self.ad_window(hit)
                return None if not s else self._gap_minutes(t, s - lead, e)
            best = self._best(st, hits, trigger_id, st["ad_keys"], values, self._ad_score, gap)
            counterpart = "ad"
        else:
            start, end = self.ad_window(alert)
            arrived = _as_utc(_parse_iso(alert.get("timestamp"))) or end
            values = self._values(alert, st["ad_keys"])
            if not start or not values:
                return None
            impact = _to_float(scfg.get("signature_impact"), 0.0)
            hits = self._search(st["sig_ids"], st["sig_groups"], st["sig_keys"], values,
                                start - lead - window, max(end, arrived))

            def score(hit):
                likelihood = self.risk_engine._signature_likelihood(scfg, hit)
                return likelihood * impact, {"signature_likelihood": round(likelihood, 6), "signature_impact": round(impact, 6)}

            def gap(hit):
                ts = _as_utc(_parse_iso(hit.get("timestamp")))
                return None if not ts else self._gap_minutes(ts, start - lead, end)
            best = self._best(st, hits, trigger_id, st["sig_keys"], values, score, gap)
            counterpart = "signature"

        if not best:
            self.logger.log("INFO", "Fusion: no counterpart in window", counterpart=counterpart,
                            entity=values, window_minutes=st["window"], hits=len(hits))
            return None
        best["counterpart"] = counterpart
        self.logger.log("INFO", "Fusion: counterpart matched", **best)
        return best


class DecisionId:
    @staticmethod
    def build(scenario: dict, context: dict) -> str:
        alert = scenario["alert"]
        base = {
            "alert_id": _safe_str(alert.get("id")),
            "timestamp": _safe_str(alert.get("timestamp")),
            "rule_id": _safe_str((alert.get("rule") or {}).get("id")),
            "agent_id": _safe_str((alert.get("agent") or {}).get("id")),
            "scenario": scenario["name"],
            "detection": scenario["detection"],
            "window": (context.get("window") or {}),
            "effective_agent": _safe_str(context.get("effective_agent")),
        }
        return _sha256_hex(json.dumps(base, sort_keys=True, ensure_ascii=False))


class RadarActiveResponse:
    def __init__(self):
        EnvLoader.load()
        self.logger = Logger(os.environ.get("AR_LOG_FILE", "/var/ossec/logs/active-responses.log"))
        self.config_path = Path(os.environ.get("AR_RISK_CONFIG", "/var/ossec/active-response/ar.yaml"))
        self.cfg_loader = ConfigLoader(self.logger, self.config_path)
        self.input_handler = WazuhInputHandler(self.logger)
        self.os = OpenSearchClient(self.logger)
        self.strategies = Registry(self.logger, self.os)
        self.decipher = DecipherClient(self.logger)
        self.risk_engine = RiskEngine(self.logger)
        self.fusion = FusionCorrelator(self.logger, self.os, self.risk_engine)
        self.email = EmailNotifier(self.logger)
        self.wazuh_api = WazuhApiClient(self.logger)
        self.planner = ActionPlanner(self.logger)
        # Guard/audit are attached per scenario in run(), once known.
        self.executor = ActionExecutor(self.logger, self.wazuh_api)

    def _build_audit(self, scenario: dict) -> Optional[AuditLog]:
        # Opt-in via allowlist_file: only a scenario that checks an
        # allowlist needs the decision recorded.
        scfg = scenario.get("config") or {}
        if not _safe_str(scfg.get("allowlist_file")).strip():
            return None
        path = os.environ.get("AR_LOG_FILE", "/var/ossec/logs/active-responses.log")
        return AuditLog(self.logger, Path(path))

    def _build_guard(self, scenario: dict) -> AllowlistGuard:
        scfg = scenario.get("config") or {}
        configured = _safe_str(scfg.get("allowlist_file")).strip()
        if not configured:
            return AllowlistGuard(self.logger, None)
        path = Path(configured)
        if not path.is_absolute():
            path = Path(os.environ.get("AR_OSSEC_ROOT", "/var/ossec")) / path
        return AllowlistGuard(self.logger, path)

    def run(self) -> int:
        self.logger.log("INFO", "RADAR Active Response started")
        cfg = self.cfg_loader.load()
        alert = self.input_handler.read_alert()
        if not alert:
            return 1

        scenario_identifier = ScenarioIdentifier(self.logger, cfg)
        scenario = scenario_identifier.identify(alert)
        if not scenario:
            self.logger.log("INFO", "No scenario match, exiting")
            return 0

        if scenario["detection"] in ("ad", "hybrid") and not AdAlertOrigin.verify(alert, self.logger):
            self.logger.log("INFO", "Untrusted AD alert, exiting without scoring or action")
            return 0

        strategy = self.strategies.get(scenario["name"])
        context = strategy.collect_context(scenario)

        if self.decipher.health_check():
            payload = strategy.build_analyze_payload(scenario, context)
            cti = self.decipher.analyze(scenario["name"], payload)
        else:
            cti = {"ok": False, "cti_score_T": 0.0, "labels": [],
                   "misp_events": [], "identified_scanners": None,
                   "case_id": None, "case_url": None, "raw": None}

        ad_grade = None
        ad_conf = None
        if scenario["detection"] in ("ad", "hybrid"):
            ad_grade, ad_conf = strategy.resolve_ad_scores(scenario)

        fusion = None
        try:
            fusion = self.fusion.correlate(scenario)
        except Exception as e:
            self.logger.log("ERROR", "Fusion failed; scoring this alert on its own", error=str(e))

        risk = self.risk_engine.compute(scenario, cti["cti_score_T"], ad_grade, ad_conf, fusion=fusion)

        decision_id = DecisionId.build(scenario, context)
        target_ip = strategy.resolve_target_ip(scenario, context)
        extras = strategy.build_display_extras(scenario, context)
        if (risk.get("components") or {}).get("fusion"):
            extras = dict(extras, fusion=risk["components"]["fusion"])
        decision = {"decision_id": decision_id, "scenario": scenario, "context": context,
                    "cti": cti, "risk": risk, "target_ip": target_ip, "extras": extras}

        if self.decipher.health_check() and risk["tier"] >= 1:
            incident = self.decipher.create_incident(decision)
            decision["incident"] = incident

        planned = self.planner.plan(decision)

        self.executor.never_block = NeverBlock(self.logger, cfg)
        self.executor.guard = self._build_guard(scenario)
        self.executor.audit = self._build_audit(scenario)
        exec_results = self.executor.execute(decision, planned)
        decision["exec_results"] = exec_results

        if planned.get("notify_email"):
            self.email.send(decision)

        self.logger.log("INFO", "RADAR Active Response completed", decision_id=decision_id, exec_results=exec_results)
        return 0


def main():
    return RadarActiveResponse().run()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        try:
            EnvLoader.load()
            Logger(os.environ.get("AR_LOG_FILE", "/var/ossec/logs/active-responses.log")).log(
                "CRITICAL",
                "Unhandled exception",
                error=str(e),
                trace=traceback.format_exc(),
            )
        except Exception:
            pass
        sys.exit(2)