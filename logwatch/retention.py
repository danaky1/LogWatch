"""PostgreSQL retention shared by maintenance commands and isolated fixtures."""


def retention_sql(event_days, incident_days, quarantine_days):
    if any(type(value) is not int or value < 1 for value in (event_days, incident_days, quarantine_days)):
        raise ValueError("Retention days must be positive integers")
    return f"""
        LOCK TABLE incidents,evidence,events,incident_reviews,quarantine,notification_outbox IN SHARE ROW EXCLUSIVE MODE;
        CREATE TEMP TABLE expired_incidents ON COMMIT DROP AS SELECT id FROM incidents i
          WHERE status IN ('closed','false_positive') AND end_ts<EXTRACT(EPOCH FROM now())-{incident_days}*86400
          AND sealed_ts<EXTRACT(EPOCH FROM now())-{incident_days}*86400
          AND NOT EXISTS(SELECT 1 FROM incidents n WHERE n.previous_incident_id=i.id)
          AND NOT EXISTS(SELECT 1 FROM notification_outbox o WHERE o.incident_id=i.id AND o.delivered_ts IS NULL);
        DELETE FROM incident_reviews WHERE incident_id IN (SELECT id FROM expired_incidents);
        DELETE FROM evidence WHERE incident_id IN (SELECT id FROM expired_incidents);
        DELETE FROM incidents WHERE id IN (SELECT id FROM expired_incidents);
        CREATE TEMP TABLE expired_events ON COMMIT DROP AS SELECT id FROM events e
          WHERE ts<EXTRACT(EPOCH FROM now())-{event_days}*86400
          AND COALESCE(received_ts,ts)<EXTRACT(EPOCH FROM now())-{event_days}*86400
          AND NOT EXISTS(SELECT 1 FROM evidence v WHERE v.event_id=e.id);
        DELETE FROM events WHERE id IN (SELECT id FROM expired_events);
        CREATE TEMP TABLE expired_quarantine ON COMMIT DROP AS SELECT id FROM quarantine
          WHERE resolved_ts<EXTRACT(EPOCH FROM now())-{quarantine_days}*86400;
        DELETE FROM quarantine WHERE id IN (SELECT id FROM expired_quarantine);
        SELECT json_build_object('incidents',(SELECT COUNT(*) FROM expired_incidents),
          'events',(SELECT COUNT(*) FROM expired_events),'quarantine',(SELECT COUNT(*) FROM expired_quarantine));
        """


def prune(store, *, event_days=30, incident_days=180, quarantine_days=30, apply=False):
    with store.lock, store.db.connection.transaction(force_rollback=not apply):
        rows = None
        for statement in retention_sql(event_days, incident_days, quarantine_days).split(';'):
            if statement.strip():
                cursor = store.db.execute(statement)
                if cursor.description:
                    rows = cursor.fetchone()['json_build_object']
        return rows
