"""Normalization, persistence and window-based incident detection."""
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from logwatch.classification import predict_event, rule_category
from logwatch.policy import DEFAULT_RULES
from logwatch.notifications import NotificationStore


RULES = DEFAULT_RULES
SCHEMA_VERSION = 2

REVIEW_TRANSITIONS = {
    'open': ('confirmed', 'closed', 'false_positive'),
    'confirmed': ('closed', 'false_positive'),
    'closed': ('open',),
    'false_positive': ('open',),
}


class ReviewConflict(Exception):
    """The requested review conflicts with the current incident state."""


def decode_cursor(value):
    try:
        timestamp, marker = value.split(",")
        timestamp, marker = float(timestamp), int(marker)
        if not math.isfinite(timestamp) or not 0 < marker <= 9223372036854775807:
            raise ValueError()
        return timestamp, marker
    except ValueError as exc:
        raise ValueError("Invalid cursor") from exc

POSTGRES_LINE = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+) UTC "
    r"\[\d+\] (?P<sqlstate>[0-9A-Z]{5}) (?P<level>[A-Z]+):\s*(?P<message>.+)",
    re.DOTALL,
)


def normalize(record, *, use_event_time=True, max_event_age_hours=24):
    if not isinstance(record, dict):
        raise ValueError("Event must be an object")
    raw = dict(record)
    try:
        raw_json = json.dumps(raw, ensure_ascii=False, allow_nan=False)
        raw_json.encode("utf-8")
    except (UnicodeError, TypeError, ValueError, RecursionError) as exc:
        raise ValueError("Event must contain valid JSON and UTF-8 text") from exc
    # Docker/Fluentd wraps structured access logs and native stderr lines.
    line = record.get("log")
    if isinstance(line, str):
        postgres = POSTGRES_LINE.fullmatch(line.rstrip()) if record.get("service") == "postgresql" else None
        if postgres:
            fields = postgres.groupdict()
            record = {**record, "timestamp": fields["timestamp"] + "+00:00", "level": fields["level"], "sqlstate": fields["sqlstate"],
                      "message": fields["message"] + " (SQLSTATE " + fields["sqlstate"] + ")"}
        elif record.get("service") == "postgresql":
            record = {**record, "message": line}
        else:
            try:
                inner = json.loads(line)
            except json.JSONDecodeError:
                inner = {"message": line}
            except RecursionError as exc:
                raise ValueError("Nested log JSON is too deep") from exc
            if isinstance(inner, dict):
                if record.get('service') == 'grafana' and isinstance(inner.get('msg'), str) and inner['msg'].strip():
                    error = inner.get('error') or inner.get('errorMessage')
                    message = inner['msg']
                    if isinstance(error, str) and error and error != message:
                        message = f'{message}: {error}'
                    record = {**record, 'message': message[:16000], 'level': inner.get('level') or 'info',
                              'timestamp': inner.get('t'), 'method': inner.get('method'), 'route': inner.get('path'),
                              'http_status': inner.get('status'), 'source_ip': inner.get('remote_addr') or 'unknown'}
                else:
                    record = {**record, **inner}
    message = record.get("message", record.get("log", ""))
    if not isinstance(message, str) or not message.strip() or len(message) > 16000:
        raise ValueError("message must contain 1..16000 characters")
    received = datetime.now(timezone.utc)
    timestamp = record.get("timestamp") if use_event_time else None
    collector_time = raw.get("collector_timestamp") if use_event_time else None
    try:
        dt = (datetime.fromisoformat(str(timestamp).replace("Z", "+00:00")) if timestamp is not None
              else datetime.fromtimestamp(float(collector_time), timezone.utc) if collector_time is not None
              else received)
        if dt.tzinfo is None:
            raise ValueError("Timezone is required")
        delta = (received - dt).total_seconds()
        if delta > max_event_age_hours * 3600 or delta < -86400:
            raise ValueError("Timestamp outside the configured ingestion window")
    except (ValueError, TypeError, OverflowError, OSError) as exc:
        raise ValueError(f"Invalid timestamp: timezone required, age <= {max_event_age_hours}h, future <= 24h") from exc
    service = record.get("service", record.get("container_name", "unknown"))
    source = record.get("source_ip", "unknown")
    level = record.get("level", "INFO")
    event_id = record.get("event_id")
    for name, value in (("service", service), ("source_ip", source), ("level", level)):
        if not isinstance(value, str) or not value or len(value) > 200:
            raise ValueError(f"Invalid {name}")
    if event_id is not None and (not isinstance(event_id, str) or not event_id or len(event_id) > 200):
        raise ValueError("Invalid event_id")
    if event_id is None and isinstance(line, str) and (collector_time is not None or timestamp is not None):
        identity = json.dumps([service, raw.get("container_id", raw.get("container_name")), raw.get("source"),
                               collector_time if collector_time is not None else timestamp, line], sort_keys=True)
        event_id = "native:" + hashlib.sha256(identity.encode()).hexdigest()
    # Intentionally classify from content, not an upstream class/ground-truth label.
    category = rule_category(message)
    context = {key: record[key] for key in ('method', 'route', 'sqlstate', 'app_event_id', 'transport_peer')
               if isinstance(record.get(key), str) and 0 < len(record[key]) <= 100}
    if type(record.get('http_status')) is int and 100 <= record['http_status'] <= 599:
        context['http_status'] = record['http_status']
    return dict(event_id=event_id, timestamp=dt.astimezone(timezone.utc).isoformat(),
                ts=dt.timestamp(), service=service, source_ip=source,
                level=level.upper(), message=message, category=category,
                raw=raw_json, received_at=received.isoformat(), received_ts=received.timestamp(),
                timestamp_source="source" if timestamp is not None else "collector" if collector_time is not None else "analyzer",
                **context)


EVENT_FIELDS = ("event_id", "timestamp", "ts", "service", "source_ip", "level", "message", "category", "raw", "confidence",
                "classifier", "decision_source", "decision_reason", "model_version", "model_threshold", "received_at",
                "received_ts", "timestamp_source", "transport_peer", "app_event_id", "recovery")


class EventStore(NotificationStore):
    event_fields = EVENT_FIELDS
    search_condition = "strpos(message_folded,?)>0"

    def _normalize(self, record):
        adapted = self.classifier.adapt(record) if hasattr(self.classifier, "adapt") else record
        event = normalize(adapted, max_event_age_hours=getattr(self.classifier, "max_event_age_hours", 24))
        if adapted is not record:
            event["raw"] = json.dumps(record, ensure_ascii=False, allow_nan=False)
            if event["event_id"] is None and isinstance(record.get("log"), str) and record.get("collector_timestamp") is not None:
                identity = json.dumps([event["service"], record.get("container_id", record.get("container_name")),
                                       record.get("source"), record["collector_timestamp"], record["log"]], sort_keys=True)
                event["event_id"] = "native:" + hashlib.sha256(identity.encode()).hexdigest()
        return event

    def _lock_services(self, services):
        raise NotImplementedError

    def _lock_incident(self, incident_id):
        raise NotImplementedError

    def _classify(self, event):
        event.update(predict_event(self.classifier, event))
        if event["service"] == "nginx" and event.get("app_event_id") not in (None, "-"):
            event.update(category="unknown", confidence=None, decision_source="abstention", decision_reason="linked_application_event")
        event.setdefault("recovery", int((event["service"], event.get("method"), event.get("route"), event.get("http_status"))
                                        == ("demo-app", "GET", "/db", 200)))
        return event

    def _save(self, event):
        fields = self.event_fields
        saved = self.db.execute(f"INSERT INTO events ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)}) "
                                "ON CONFLICT(event_id) DO NOTHING RETURNING id", [event.get(field) for field in fields]).fetchone()
        if saved:
            event["id"] = saved["id"]
            if event["recovery"]:
                self._mark_recovery(event)
            else:
                self._correlate(event)
                self.queue_notifications(event)
        self._count(event["service"], event["received_ts"], "accepted" if saved else "duplicates",
                    event["ts"] if saved else None)
        return bool(saved)

    def _count(self, service, received, disposition, timestamp=None):
        self.db.execute(f"""INSERT INTO source_stats(service,last_received_ts,{disposition},last_event_ts,last_delay_seconds)
            VALUES (?,?,1,?,?) ON CONFLICT(service) DO UPDATE SET {disposition}=source_stats.{disposition}+1,
            last_received_ts=GREATEST(source_stats.last_received_ts,excluded.last_received_ts),
            last_event_ts=GREATEST(COALESCE(source_stats.last_event_ts,excluded.last_event_ts),
                              COALESCE(excluded.last_event_ts,source_stats.last_event_ts)),
            last_delay_seconds=CASE WHEN excluded.last_event_ts IS NOT NULL AND excluded.last_received_ts>=source_stats.last_received_ts
                THEN excluded.last_delay_seconds ELSE source_stats.last_delay_seconds END""",
            (service, received, timestamp, received - timestamp if timestamp is not None else None))

    def _quarantine(self, record, error):
        raw = json.dumps(record, sort_keys=True, ensure_ascii=True)
        service = record.get("service", record.get("container_name")) if isinstance(record, dict) else None
        if isinstance(record, dict) and service not in ("postgresql", "grafana") and isinstance(record.get("log"), str):
            try:
                inner = json.loads(record["log"])
            except (json.JSONDecodeError, RecursionError):
                inner = None
            if isinstance(inner, dict):
                service = inner.get("service", service)
        if not isinstance(service, str) or not service or len(service) > 200:
            service = "unknown"
        else:
            service = service.encode("utf-8", errors="replace").decode().replace("\x00", "\ufffd")
        received = datetime.now(timezone.utc).timestamp()
        self.db.execute("""INSERT INTO quarantine(fingerprint,service,raw,error,received_ts,last_seen_ts)
            VALUES (?,?,?,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET
            last_seen_ts=excluded.last_seen_ts,attempts=quarantine.attempts+1""",
            (hashlib.sha256(raw.encode()).hexdigest(), service, raw, str(error), received, received))
        self._count(service, received, "rejected")

    def _prepare_batch(self, records, *, partial):
        if not isinstance(records, list) or not 1 <= len(records) <= 500:
            raise ValueError("Expected 1..500 events")
        prepared, rejected = [], []
        for record in records:
            try:
                prepared.append(self._normalize(record))
            except ValueError as exc:
                if not partial:
                    raise
                rejected.append((record, exc))
        return prepared, rejected

    def ingest(self, records, *, partial=False):
        pending, rejected = self._prepare_batch(records, partial=partial)
        prepared = [self._classify(event) for event in pending]
        with self.lock, self.db:
            self._lock_services({event["service"] for event in prepared})
            accepted = sum(self._save(event) for event in prepared)
            for record, error in rejected:
                self._quarantine(record, error)
        result = {"accepted": accepted, "duplicates": len(prepared) - accepted}
        if partial:
            result["rejected"] = len(rejected)
        return result

    def quarantined(self):
        with self.lock:
            return [dict(row) for row in self.db.execute("SELECT id,service,error,received_ts,last_seen_ts,attempts,resolved_ts "
                                                        "FROM quarantine ORDER BY CASE WHEN resolved_ts IS NULL THEN 0 ELSE 1 END,id DESC LIMIT 100")]

    def retry_quarantine(self, identifier, payload):
        with self.lock, self.db:
            row = self.db.execute("SELECT raw,resolved_ts FROM quarantine WHERE id=?", (identifier,)).fetchone()
            if row is None:
                return None
            if row["resolved_ts"] is not None:
                raise ReviewConflict("Quarantine item is already resolved")
            event = self._classify(self._normalize(json.loads(row["raw"]) if payload is None else payload))
            self._lock_services({event["service"]})
            changed = self.db.execute("UPDATE quarantine SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL",
                                      (event["received_ts"], identifier)).rowcount
            if not changed:
                raise ReviewConflict("Quarantine item is already resolved")
            accepted = int(self._save(event))
            return {"accepted": accepted, "duplicates": 1 - accepted}

    def _mark_recovery(self, event):
        service, timestamp = event["service"], event["ts"]
        rows = self.db.execute("""SELECT * FROM incidents WHERE type='database_unavailable' AND service=? AND classifier=?
            AND source_ip='dependency' AND start_ts<=? AND (recovered_ts IS NULL OR recovered_ts>?)
            ORDER BY end_ts DESC,id DESC""", (service, self.classifier.name, timestamp, timestamp)).fetchall()
        for incident in rows:
            if incident["end_ts"] < timestamp and incident != rows[0]:
                continue
            identifier = incident["id"]
            if incident["end_ts"] > timestamp:
                # The recovery itself can arrive after the next failure.
                new = self.db.execute("""INSERT INTO incidents
                    (type,service,source_ip,classifier,severity,start_ts,end_ts,evidence_count,reason,previous_incident_id,recovered_ts)
                    VALUES (?,?,?,?,?,?,?,0,?,?,?) RETURNING id""",
                    (incident["type"], service, "dependency", incident["classifier"], incident["severity"], timestamp, incident["end_ts"],
                     incident["reason"], identifier, incident["recovered_ts"])).fetchone()["id"]
                self.db.execute("""UPDATE evidence SET incident_id=? WHERE incident_id=?
                    AND event_id IN (SELECT id FROM events WHERE ts>?)""", (new, identifier, timestamp))
                self._refresh_counts(new)
                self._refresh_counts(identifier)
                moved = self.db.execute("SELECT event_id FROM evidence WHERE incident_id=? LIMIT 1", (new,)).fetchone()
                if moved:
                    self.queue_notifications({"id": moved["event_id"]})
            self.db.execute("UPDATE incidents SET recovered_ts=? WHERE id=?", (timestamp, identifier))

        # If both failures were first seen after the marker, the earlier card may be created later.
        self.db.execute("""UPDATE incidents AS following SET previous_incident_id=(
              SELECT id FROM incidents AS prior WHERE prior.type=following.type AND prior.service=following.service
                AND prior.source_ip=following.source_ip AND prior.classifier=following.classifier AND prior.recovered_ts=? ORDER BY prior.end_ts DESC,prior.id DESC LIMIT 1)
            WHERE following.type='database_unavailable' AND following.service=? AND following.classifier=? AND following.source_ip='dependency'
              AND following.previous_incident_id IS NULL AND following.start_ts>?
              AND NOT EXISTS(SELECT 1 FROM events WHERE service=? AND recovery=1 AND classifier=following.classifier AND ts>? AND ts<following.start_ts)""",
            (timestamp, service, self.classifier.name, timestamp, service, timestamp))

    def _refresh_counts(self, incident_id):
        self.db.execute("""UPDATE incidents SET (start_ts,end_ts,evidence_count)=(
            SELECT MIN(ts),MAX(ts),COUNT(*) FROM events JOIN evidence ON events.id=evidence.event_id
            WHERE incident_id=?) WHERE id=?""", (incident_id, incident_id))

    def _correlate(self, event):
        rule = getattr(self.classifier, "rules", RULES).get(event["category"])
        if rule is None:
            return
        kind, threshold, window, severity = rule
        # Re-evaluate all windows affected by late arrivals (up to 24 hours).
        source = "dependency" if kind == "database_unavailable" else event["source_ip"]
        if source == "unknown":  # Do not combine unrelated, unidentified clients.
            return
        timestamp, service = event["ts"], event["service"]
        incident_key = kind, service, source, self.classifier.name
        cuts = self.db.execute("""SELECT
            MAX(CASE WHEN sealed_ts<? THEN sealed_ts END) AS earlier,
            MIN(CASE WHEN sealed_ts>=? THEN sealed_ts END) AS later
            FROM incidents WHERE type=? AND service=? AND source_ip=? AND classifier=? AND sealed_ts IS NOT NULL""",
            (timestamp, timestamp, *incident_key)).fetchone()
        after = float("-inf") if cuts["earlier"] is None else cuts["earlier"]
        through = float("inf") if cuts["later"] is None else cuts["later"]
        recovery_end = None
        if kind == "database_unavailable":
            recovery = self.db.execute("""SELECT
                (SELECT MAX(ts) FROM events WHERE recovery=1 AND service=? AND classifier=? AND ts<?) AS earlier,
                (SELECT MIN(ts) FROM events WHERE recovery=1 AND service=? AND classifier=? AND ts>=?) AS later""",
                (service, self.classifier.name, timestamp, service, self.classifier.name, timestamp)).fetchone()
            before, recovery_end = recovery["earlier"], recovery["later"]
            if before is not None:
                after = max(after, before)
            if recovery_end is not None:
                through = min(through, recovery_end)
        params = [event["category"], service, self.classifier.name]
        predicate = "category=? AND service=? AND classifier=?"
        if kind != "database_unavailable":
            predicate += " AND source_ip=?"
            params.append(source)
        predicate += " AND ts>? AND ts BETWEEN ? AND ?"
        bounds = [*params, after, timestamp - window, min(timestamp + window, through)]
        matches = self.db.execute("""SELECT id,start_ts,end_ts, EXISTS(SELECT 1 FROM incident_reviews WHERE incident_id=incidents.id)
            OR EXISTS(SELECT 1 FROM incidents AS following WHERE following.previous_incident_id=incidents.id) AS protected
            FROM incidents WHERE type=? AND service=? AND source_ip=? AND classifier=? AND (sealed_ts IS NULL OR sealed_ts>=?)
              AND end_ts>? AND start_ts<=? AND start_ts<=? AND end_ts>=? ORDER BY protected DESC,id""",
            (*incident_key, timestamp, after, through, timestamp + window * 2, timestamp - window * 2)).fetchall()
        if len(matches) == 1 and timestamp - window <= matches[0]["end_ts"] <= timestamp:
            match = matches[0]
            following = self.db.execute(f"SELECT 1 FROM events WHERE {predicate} AND ts>? LIMIT 1",
                                        (*bounds, timestamp)).fetchone()
            if following is None and match["end_ts"] == timestamp:
                # With an unchanged right edge, all previous members were already attached.
                self.db.execute("INSERT INTO evidence VALUES (?,?)", (match["id"], event["id"]))
                self.db.execute("UPDATE incidents SET evidence_count=evidence_count+1 WHERE id=?", (match["id"],))
                return
            if following is None:
                count = self.db.execute(f"SELECT COUNT(*) AS n FROM (SELECT 1 FROM events WHERE {predicate} LIMIT ?) AS matched",
                                        (*bounds, threshold)).fetchone()["n"]
                if count >= threshold:
                    # The new window overlaps the last qualifying window. Only its new tail needs links.
                    inserted = self.db.execute(f"""INSERT INTO evidence SELECT ?,id FROM events
                        WHERE {predicate} AND ts>?""", (match["id"], *bounds, match["end_ts"])).rowcount
                    self.db.execute("UPDATE incidents SET end_ts=?,evidence_count=evidence_count+? WHERE id=?",
                                    (timestamp, inserted, match["id"]))
                    return
        rows = self.db.execute(f"SELECT ts FROM events WHERE {predicate} ORDER BY ts,id", bounds).fetchall()
        left = 0
        start, end = None, None
        for right, row in enumerate(rows):
            if row["ts"] < timestamp:
                continue
            # Equal-time records share one window; process it once, including all ties.
            if right + 1 < len(rows) and rows[right + 1]["ts"] == row["ts"]:
                continue
            while rows[left]["ts"] < row["ts"] - window:
                left += 1
            if right - left + 1 < threshold:
                continue
            if start is None:
                start = rows[left]["ts"]
            end = row["ts"]
        if start is None:
            return
        matches = [row for row in matches if row["start_ts"] <= end + window and row["end_ts"] >= start - window]
        merged = False
        if matches:
            incident_id = matches[0]["id"]
            for other in matches[1:]:
                if other["protected"]:
                    continue
                self.db.execute("INSERT INTO evidence SELECT ?,event_id FROM evidence WHERE incident_id=? ON CONFLICT DO NOTHING",
                                (incident_id, other["id"]))
                self.db.execute("DELETE FROM evidence WHERE incident_id=?", (other["id"],))
                self.db.execute("DELETE FROM incidents WHERE id=?", (other["id"],))
                merged = True
        else:
            prior = self.db.execute("""SELECT id FROM incidents WHERE type=? AND service=? AND source_ip=? AND classifier=?
                AND end_ts<=? AND (sealed_ts<=? OR recovered_ts<=?) ORDER BY end_ts DESC,id DESC LIMIT 1""",
                (*incident_key, after, after, after)).fetchone()
            incident_id = self.db.execute("""INSERT INTO incidents
                (type,service,source_ip,classifier,severity,start_ts,end_ts,evidence_count,reason,recovered_ts,previous_incident_id)
                VALUES (?,?,?,?,?,?,?,0,?,?,?) RETURNING id""", (*incident_key, severity, start, end,
                f"At least {threshold} matching events in {window}s; classifier={self.classifier.name}",
                recovery_end, prior["id"] if prior else None)).fetchone()["id"]
        inserted = self.db.execute(f"""INSERT INTO evidence
            SELECT ?,id FROM events WHERE {predicate} ON CONFLICT DO NOTHING""", (incident_id, *params, after, start, end)).rowcount
        if merged:
            self._refresh_counts(incident_id)
        else:
            self.db.execute("""UPDATE incidents SET start_ts=LEAST(start_ts,?),end_ts=GREATEST(end_ts,?),
                evidence_count=evidence_count+? WHERE id=?""", (start, end, inserted, incident_id))
        if recovery_end is not None:
            self.db.execute("""UPDATE incidents SET previous_incident_id=COALESCE(previous_incident_id,?)
                WHERE type=? AND service=? AND source_ip=? AND classifier=? AND start_ts>? AND id<>?
                AND NOT EXISTS(SELECT 1 FROM events WHERE service=? AND recovery=1 AND classifier=incidents.classifier AND ts>? AND ts<incidents.start_ts)""",
                (incident_id, *incident_key, recovery_end, incident_id, service, recovery_end))

    def _page(self, sql, params, clock, limit, page_size, cursor):
        if cursor:
            sql += f" AND ({clock},id)<(?,?)"
            params.extend(decode_cursor(cursor))
        with self.lock:
            rows = [dict(row) for row in self.db.execute(f"{sql} ORDER BY {clock} DESC,id DESC LIMIT ?",
                                                        [*params, page_size + 1 if page_size else limit])]
        if page_size is None:
            return rows
        token = f"{rows[page_size - 1][clock]},{rows[page_size - 1]['id']}" if len(rows) > page_size else None
        return {"items": rows[:page_size], "next_cursor": token}

    def events(self, category="", service="", query="", limit=100, event_id="", level="", since=None, until=None,
               page_size=None, cursor="", summary=False, incident_id=None):
        fields = ("id,event_id,ts,timestamp,service,source_ip,level,category,substr(message,1,1000) AS message,"
                  "classifier,confidence,decision_source,decision_reason,model_version,model_threshold,"
                  "received_at,timestamp_source,transport_peer,app_event_id")
        sql, params = f"SELECT {fields if summary else '*'} FROM events WHERE 1=1", []
        for field, value in (("category", category), ("service", service), ("event_id", event_id), ("level", level.upper())):
            if value:
                sql += f" AND {field}=?"
                params.append(value)
        if incident_id is not None:
            sql += " AND EXISTS(SELECT 1 FROM evidence WHERE incident_id=? AND event_id=events.id)"
            params.append(incident_id)
        if query:
            sql += " AND " + self.search_condition
            params.append(query.casefold())
        sql = self._date_filter(sql, params, "ts", since, until)
        return self._page(sql, params, "ts", limit, page_size, cursor)

    @staticmethod
    def _date_filter(sql, params, clock, since, until):
        for comparator, bound in ((">=", since), ("<=", until)):
            if bound is not None:
                sql += f" AND {clock}{comparator}?"
                params.append(bound)
        return sql

    def incidents(self, *, status="", service="", severity="", since=None, until=None, page_size=None, cursor=""):
        sql, params = "SELECT * FROM incidents WHERE 1=1", []
        for field, value in (("status", status), ("service", service), ("severity", severity)):
            if value:
                sql += f" AND {field}=?"
                params.append(value)
        sql = self._date_filter(sql, params, "end_ts", since, until)
        return self._page(sql, params, "end_ts", 200, page_size, cursor)

    def raw_event(self, identifier):
        with self.lock:
            row = self.db.execute("SELECT raw FROM events WHERE id=?", (identifier,)).fetchone()
            return {"raw": row["raw"]} if row else None

    def quarantine_item(self, identifier):
        with self.lock:
            row = self.db.execute("SELECT * FROM quarantine WHERE id=?", (identifier,)).fetchone()
            return dict(row) if row else None

    def export_reviews(self, *, status="", service="", severity="", since=None, until=None, page_size=200, before=0):
        sql, params = """SELECT r.id,r.incident_id,r.previous_status,r.status,r.comment,r.timestamp,r.actor,
            i.service,i.type,i.severity,i.status AS current_status FROM incident_reviews r
            JOIN incidents i ON i.id=r.incident_id WHERE 1=1""", []
        for field, value in (("i.status", status), ("i.service", service), ("i.severity", severity)):
            if value:
                sql += f" AND {field}=?"
                params.append(value)
        sql = self._date_filter(sql, params, "i.end_ts", since, until)
        if before:
            sql += " AND r.id<?"
            params.append(before)
        with self.lock:
            rows = [dict(row) for row in self.db.execute(sql + " ORDER BY r.id DESC LIMIT ?", [*params, page_size+1])]
        return {"items": rows[:page_size], "next_before": rows[page_size-1]["id"] if len(rows)>page_size else None}

    def metrics(self):
        with self.lock:
            rows = [dict(row) for row in self.db.execute("SELECT * FROM source_stats ORDER BY service")]
            quarantine = self.db.execute("SELECT COUNT(*) AS n,MIN(received_ts) AS oldest FROM quarantine WHERE resolved_ts IS NULL").fetchone()
        now = datetime.now(timezone.utc).timestamp()
        for row in rows:
            row["source_age_seconds"] = max(0, now - row["last_event_ts"]) if row["last_event_ts"] is not None else None
        return {"sources": rows, "quarantine_pending": quarantine["n"],
                "notifications": self.notification_metrics(),
                "quarantine_oldest_seconds": now - quarantine["oldest"] if quarantine["oldest"] is not None else None}

    def ready(self):
        with self.lock:
            return self.db.execute("SELECT value FROM settings WHERE key='classifier'").fetchone()["value"] == self.classifier.name

    def detail(self, incident_id, *, summary=False):
        if not 0 < incident_id <= 9223372036854775807:
            return None
        with self.lock:
            row = self.db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if row is None:
                return None
            reviews = [dict(r) for r in self.db.execute("""SELECT id,previous_status,status,comment,timestamp,actor
                FROM incident_reviews WHERE incident_id=? ORDER BY id DESC""" + (" LIMIT 50" if summary else ""), (incident_id,))]
            page = self.events(incident_id=incident_id, page_size=20, summary=True) if summary else {
                "items": [dict(r) for r in self.db.execute("""SELECT events.* FROM events
                        JOIN evidence ON events.id=evidence.event_id WHERE incident_id=? ORDER BY ts,id""", (incident_id,))],
                "next_cursor": None}
            return {**dict(row), "events": page["items"], "evidence_cursor": page["next_cursor"],
                    "reviews": reviews, "review_revision": reviews[0]['id'] if reviews else 0,
                    "allowed_statuses": REVIEW_TRANSITIONS[row['status']]}

    def review(self, incident_id, payload, *, actor="local", summary=False):
        if not isinstance(payload, dict):
            raise ValueError('Expected a review object')
        status = payload.get('status')
        previous = payload.get('expected_status')
        revision = payload.get('expected_revision')
        comment = payload.get('comment', '')
        if not isinstance(status, str) or not isinstance(previous, str) or status not in REVIEW_TRANSITIONS or previous not in REVIEW_TRANSITIONS:
            raise ValueError('Invalid incident status')
        if not isinstance(comment, str) or len(comment) > 1000:
            raise ValueError('Comment must be at most 1000 characters')
        if type(revision) is not int or not 0 <= revision <= 9223372036854775807:
            raise ValueError('Invalid review revision')
        comment = comment.strip()
        comment.encode('utf-8')
        if status == 'false_positive' and not comment:
            raise ValueError('A comment is required for a false positive')
        if not 0 < incident_id <= 9223372036854775807:
            return None
        with self.lock, self.db:
            if status not in REVIEW_TRANSITIONS[previous]:
                raise ReviewConflict('The requested transition is unavailable')
            self._lock_incident(incident_id)
            now = datetime.now(timezone.utc)
            changed = self.db.execute('''UPDATE incidents SET status=?,
                sealed_ts=CASE WHEN ? IN ('closed','false_positive') THEN GREATEST(end_ts,?,COALESCE(sealed_ts,end_ts))
                               ELSE sealed_ts END WHERE id=? AND status=?
                AND COALESCE((SELECT MAX(id) FROM incident_reviews WHERE incident_id=incidents.id),0)=?''',
                (status, status, now.timestamp(), incident_id, previous, revision)).rowcount
            if changed:
                self.db.execute('INSERT INTO incident_reviews (incident_id,previous_status,status,comment,timestamp,actor) VALUES (?,?,?,?,?,?)',
                                (incident_id, previous, status, comment, now.isoformat(), actor))
                return self.detail(incident_id, summary=summary)
            row = self.db.execute('SELECT status FROM incidents WHERE id=?', (incident_id,)).fetchone()
            if row is None:
                return None
            raise ReviewConflict('Incident review changed')

    def assign(self, incident_id, payload, *, actor="local"):
        if not isinstance(payload, dict) or not isinstance(payload.get("assignee"), str) or len(payload["assignee"]) > 100:
            raise ValueError("assignee must be a string of at most 100 characters")
        revision = payload.get("expected_revision")
        if type(revision) is not int or not 0 <= revision <= 9223372036854775807:
            raise ValueError("Invalid review revision")
        assignee = payload["assignee"].strip()
        assignee.encode("utf-8")
        with self.lock, self.db:
            self._lock_incident(incident_id)
            row = self.db.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if row is None:
                return None
            changed = self.db.execute("""UPDATE incidents SET assignee=? WHERE id=?
                AND COALESCE((SELECT MAX(id) FROM incident_reviews WHERE incident_id=incidents.id),0)=?""",
                (assignee, incident_id, revision)).rowcount
            if not changed:
                raise ReviewConflict("Incident review changed")
            self.db.execute("""INSERT INTO incident_reviews(incident_id,previous_status,status,comment,timestamp,actor)
                VALUES (?,?,?,?,?,?)""", (incident_id, row["status"], row["status"], "Assignee: " + (assignee or "unassigned"),
                                         datetime.now(timezone.utc).isoformat(), actor))
            return self.detail(incident_id, summary=True)
