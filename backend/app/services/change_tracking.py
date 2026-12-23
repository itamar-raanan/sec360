from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.change_event import ChangeEvent, EntityStateSnapshot
from app.models.endpoint import Endpoint
from app.models.user import User
from app.services.compliance_agents import load_required_compliance_agents
from app.services.siem import queue_change_event
from app.services.agent_activity import PRODUCT_LABELS, load_agent_activity


TRACKING_MARKER_TYPE = "system"
TRACKING_MARKER_ID = "inventory-change-tracking-v1"


async def record_change_event(
    db: AsyncSession,
    *,
    event_type: str,
    entity_type: str,
    entity_id: str,
    entity_name: str | None,
    action: str,
    severity: str = "info",
    source: str = "sec360",
    actor_email: str | None = None,
    before: dict | None = None,
    after: dict | None = None,
    details: dict | None = None,
) -> ChangeEvent:
    event = ChangeEvent(
        event_type=event_type,
        entity_type=entity_type,
        entity_id=entity_id,
        entity_name=entity_name,
        action=action,
        severity=severity,
        source=source,
        actor_email=actor_email,
        before=before,
        after=after,
        details=details,
    )
    db.add(event)
    await queue_change_event(db, event)
    return event


def _endpoint_state(endpoint: Endpoint, required_keys: set[str], activity: dict | None = None) -> dict[str, Any]:
    compliance = endpoint.compliance_status
    presence = dict(compliance.agent_presence or {}) if compliance else {}
    products = {key: bool(presence.get(key, False)) for key in sorted(required_keys)}
    if activity:
        for product, observation in activity["sources"].items():
            if product in products and observation["ready"]:
                products[product] = observation["present"]
    controls = {
        "edr_version_ok": compliance.edr_version_ok if compliance else None,
        "dlp_version_ok": compliance.dlp_version_ok if compliance else None,
        "wss_version_ok": compliance.wss_version_ok if compliance else None,
        "disk_encrypted": compliance.disk_encrypted if compliance else None,
        "device_control_enabled": compliance.device_control_enabled if compliance else None,
    }
    return {
        "hostname": endpoint.hostname,
        "source": endpoint.source,
        "active": bool(endpoint.is_active and endpoint.lifecycle_state == "active"),
        "lifecycle_state": endpoint.lifecycle_state,
        "owner_user_id": str(endpoint.owner_user_id) if endpoint.owner_user_id else None,
        "compliance_status": compliance.status if compliance else "not_evaluated",
        "products": products,
        "controls": controls,
        "agent_connection_health": activity,
    }


def _user_state(user: User) -> dict[str, Any]:
    return {
        "email": user.email,
        "full_name": user.full_name,
        "enabled": user.employment_status == "active" and not user.suspended,
        "employment_status": user.employment_status,
        "suspended": bool(user.suspended),
        "mfa_enabled": bool(user.mfa_enabled),
        "sources": user.sources or {},
    }


async def _emit_endpoint_changes(
    db: AsyncSession,
    endpoint_id: str,
    old: dict | None,
    new: dict,
    skip_products: set[str] | None = None,
) -> int:
    count = 0
    common = {
        "entity_type": "endpoint",
        "entity_id": endpoint_id,
        "entity_name": new["hostname"],
        "source": new.get("source") or "sec360",
    }
    if old is None:
        await record_change_event(
            db, event_type="endpoint.detected", action="detected", after=new,
            details={"message": "New endpoint detected"}, **common,
        )
        # Product values on a newly discovered endpoint are its baseline, not
        # changes. A later present <-> missing transition will be logged.
        return 1

    if old.get("active") != new.get("active"):
        enabled = new["active"]
        await record_change_event(
            db,
            event_type=f"endpoint.{'enabled' if enabled else 'disabled'}",
            action="enabled" if enabled else "disabled",
            severity="info" if enabled else "warning",
            before={"active": old.get("active"), "lifecycle_state": old.get("lifecycle_state")},
            after={"active": enabled, "lifecycle_state": new.get("lifecycle_state")},
            **common,
        )
        count += 1
    old_products = old.get("products", {})
    for product in sorted(new["products"]):
        if product in (skip_products or set()):
            continue
        was_present = bool(old_products.get(product, False))
        is_present = bool(new["products"].get(product, False))
        newly_tracked = product not in old_products
        # Adding a product to the compliance scope establishes a baseline,
        # whether the product is present or absent. Neither state is a change.
        if newly_tracked:
            continue
        if was_present == is_present:
            continue
        await record_change_event(
            db,
            event_type="endpoint.product_added" if is_present else "endpoint.product_missing",
            action="added" if is_present else "missing",
            severity="info" if is_present else "warning",
            before={"product": product, "present": was_present},
            after={"product": product, "present": is_present},
            details={"product": product},
            **common,
        )
        count += 1
    if old.get("compliance_status") != new.get("compliance_status"):
        await record_change_event(
            db,
            event_type="endpoint.compliance_changed",
            action="changed",
            severity="info" if new["compliance_status"] == "compliant" else "warning",
            before={"status": old.get("compliance_status")},
            after={"status": new.get("compliance_status")},
            **common,
        )
        count += 1
    old_controls = old.get("controls", {})
    for control, value in new.get("controls", {}).items():
        previous_value = old_controls.get(control)
        if control in old_controls and previous_value == value:
            continue
        await record_change_event(
            db,
            event_type="endpoint.compliance_control_changed",
            action="changed",
            severity="warning" if value is False else "info",
            before={"control": control, "value": previous_value},
            after={"control": control, "value": value},
            details={"control": control},
            **common,
        )
        count += 1
    if old.get("owner_user_id") != new.get("owner_user_id"):
        await record_change_event(
            db,
            event_type="endpoint.owner_changed",
            action="changed",
            before={"owner_user_id": old.get("owner_user_id")},
            after={"owner_user_id": new.get("owner_user_id")},
            **common,
        )
        count += 1
    changed_fields = {
        field: {"before": old.get(field), "after": new.get(field)}
        for field in ("hostname", "source", "lifecycle_state")
        if old.get(field) != new.get(field)
    }
    if changed_fields:
        await record_change_event(
            db,
            event_type="endpoint.inventory_changed",
            action="changed",
            before={key: value["before"] for key, value in changed_fields.items()},
            after={key: value["after"] for key, value in changed_fields.items()},
            details={"changed_fields": sorted(changed_fields)},
            **common,
        )
        count += 1
    return count


async def _emit_agent_health_changes(db, endpoint_id: str, old: dict | None, new: dict) -> int:
    health = new["agent_connection_health"]
    previous = (old or {}).get("agent_connection_health") or {}
    known = dict(previous.get("incident_states", {}))
    count = 0
    common = {
        "entity_type": "endpoint", "entity_id": endpoint_id,
        "entity_name": new["hostname"],
    }
    for condition, current in health["checks"].items():
        # Preserve incident state through collector failures, missing timestamps,
        # and explicit endpoint dispositions. Unknown is not a recovery.
        if current is None:
            continue
        was = known.get(condition)
        known[condition] = current
        direction_changed = (
            condition == "gap" and current and was is True
            and previous.get("lagging_product") is not None
            and previous.get("lagging_product") != health["lagging_product"]
        )
        if current == was and not direction_changed:
            continue
        if not current and was is not True:
            continue
        product = next((key for key in PRODUCT_LABELS if condition.startswith(f"{key}_")), None)
        label = PRODUCT_LABELS.get(product, "Puppet / SentinelOne")
        details = {
            "message": health["message"],
            "puppet_last_seen": health["sources"]["puppet"]["last_seen"],
            "sentinelone_last_seen": health["sources"]["sentinelone"]["last_seen"],
            "threshold_hours": health["threshold_hours"],
            "gap_seconds": health["gap_seconds"], "lagging_product": health["lagging_product"],
        }
        if condition == "gap":
            event_type = "endpoint.agent_connection_gap" if current else "endpoint.agent_connection_gap_resolved"
            before = {key: previous.get(key) for key in ("gap_seconds", "lagging_product", "threshold_hours")}
            before.update({
                "puppet_last_seen": previous.get("sources", {}).get("puppet", {}).get("last_seen"),
                "sentinelone_last_seen": previous.get("sources", {}).get("sentinelone", {}).get("last_seen"),
            })
            after = {key: health[key] for key in ("gap_seconds", "lagging_product", "threshold_hours")}
            after.update({"puppet_last_seen": details["puppet_last_seen"], "sentinelone_last_seen": details["sentinelone_last_seen"]})
            if not current:
                details["message"] = "Puppet and SentinelOne reporting times are back within the configured threshold."
        else:
            observation = health["sources"][product]
            prior_observation = previous.get("sources", {}).get(product, {})
            timestamp_condition = condition.endswith("timestamp_missing")
            event_type = (
                "endpoint.agent_timestamp_missing" if current else "endpoint.agent_timestamp_restored"
            ) if timestamp_condition else (
                "endpoint.product_missing" if current else "endpoint.product_added"
            )
            before = {"product": product, "present": prior_observation.get("present"), "last_seen": prior_observation.get("last_seen")}
            after = {"product": product, "present": observation["present"], "last_seen": observation["last_seen"]}
            details.update({"product": product, "source_identifiers": observation["identifiers"] or prior_observation.get("identifiers", [])})
            details["message"] = (
                f"{label} is present, but the source did not provide a reporting timestamp."
                if timestamp_condition and current else f"{label} reporting timestamp is available again."
                if timestamp_condition else f"{label} is missing from the latest successfully collected inventory."
                if current else f"{label} is present in the collected inventory again."
            )
        await record_change_event(
            db, event_type=event_type, action="missing" if current else "restored",
            severity="warning" if current else "info", source=product or "correlation",
            before=before, after=after, details=details, **common,
        )
        count += 1
    health["incident_states"] = known
    return count


async def _emit_user_changes(db: AsyncSession, user_id: str, old: dict | None, new: dict) -> int:
    count = 0
    common = {
        "entity_type": "user",
        "entity_id": user_id,
        "entity_name": new["email"],
        "source": "directory",
    }
    if old is None:
        await record_change_event(
            db, event_type="user.detected", action="detected", after=new,
            details={"message": "New user detected"}, **common,
        )
        return 1
    if old.get("enabled") != new.get("enabled"):
        enabled = new["enabled"]
        await record_change_event(
            db,
            event_type=f"user.{'enabled' if enabled else 'disabled'}",
            action="enabled" if enabled else "disabled",
            severity="info" if enabled else "warning",
            before={
                "enabled": old.get("enabled"),
                "employment_status": old.get("employment_status"),
                "suspended": old.get("suspended"),
            },
            after={
                "enabled": enabled,
                "employment_status": new.get("employment_status"),
                "suspended": new.get("suspended"),
            },
            **common,
        )
        count += 1
    if old.get("mfa_enabled") != new.get("mfa_enabled"):
        enabled = new["mfa_enabled"]
        await record_change_event(
            db,
            event_type=f"user.mfa_{'enabled' if enabled else 'disabled'}",
            action="enabled" if enabled else "disabled",
            severity="info" if enabled else "warning",
            before={"mfa_enabled": old.get("mfa_enabled")},
            after={"mfa_enabled": enabled},
            **common,
        )
        count += 1
    old_sources = set((old.get("sources") or {}).keys())
    new_sources = set((new.get("sources") or {}).keys())
    if old_sources != new_sources:
        await record_change_event(
            db,
            event_type="user.sources_changed",
            action="changed",
            before={"sources": sorted(old_sources)},
            after={"sources": sorted(new_sources)},
            details={
                "added": sorted(new_sources - old_sources),
                "removed": sorted(old_sources - new_sources),
            },
            **common,
        )
        count += 1
    changed_fields = {
        field: {"before": old.get(field), "after": new.get(field)}
        for field in ("email", "full_name", "employment_status", "suspended")
        if old.get(field) != new.get(field)
    }
    if changed_fields:
        await record_change_event(
            db,
            event_type="user.compliance_changed",
            action="changed",
            severity="warning" if not new.get("enabled") else "info",
            before={key: value["before"] for key, value in changed_fields.items()},
            after={key: value["after"] for key, value in changed_fields.items()},
            details={"changed_fields": sorted(changed_fields)},
            **common,
        )
        count += 1
    return count


async def capture_inventory_changes(db: AsyncSession) -> int:
    """Compare the current inventory with its last snapshot and emit changes."""
    now = datetime.now(timezone.utc)
    await db.flush()
    required_keys = {agent.key for agent in await load_required_compliance_agents(db)}
    activity = await load_agent_activity(db)
    endpoints = (await db.execute(
        select(Endpoint).options(selectinload(Endpoint.compliance_status))
    )).scalars().all()
    users = (await db.execute(select(User))).scalars().all()
    snapshots = (await db.execute(select(EntityStateSnapshot))).scalars().all()
    by_key = {(item.entity_type, item.entity_id): item for item in snapshots}
    initialized = (TRACKING_MARKER_TYPE, TRACKING_MARKER_ID) in by_key
    current_keys: set[tuple[str, str]] = set()
    emitted = 0

    for endpoint in endpoints:
        entity_id = str(endpoint.id)
        key = ("endpoint", entity_id)
        current_keys.add(key)
        snapshot = by_key.get(key)
        old = snapshot.state if snapshot else None
        health = activity.for_endpoint(endpoint.id, active=bool(endpoint.is_active and endpoint.lifecycle_state == "active"))
        state = _endpoint_state(endpoint, required_keys, health)
        previous_health = (old or {}).get("agent_connection_health") or {}
        skip_products = {
            product for product in PRODUCT_LABELS
            if health["sources"][product]["ready"]
            or f"{product}_missing" in previous_health.get("incident_states", {})
        }
        if initialized:
            emitted += await _emit_endpoint_changes(db, entity_id, old, state, skip_products)
        emitted += await _emit_agent_health_changes(db, entity_id, old, state)
        if snapshot:
            snapshot.state = state
            snapshot.updated_at = now
        else:
            db.add(EntityStateSnapshot(entity_type="endpoint", entity_id=entity_id, state=state, updated_at=now))

    for user in users:
        entity_id = str(user.id)
        key = ("user", entity_id)
        current_keys.add(key)
        state = _user_state(user)
        snapshot = by_key.get(key)
        if initialized:
            emitted += await _emit_user_changes(db, entity_id, snapshot.state if snapshot else None, state)
        if snapshot:
            snapshot.state = state
            snapshot.updated_at = now
        else:
            db.add(EntityStateSnapshot(entity_type="user", entity_id=entity_id, state=state, updated_at=now))

    if initialized:
        for snapshot in snapshots:
            key = (snapshot.entity_type, snapshot.entity_id)
            if snapshot.entity_type not in {"endpoint", "user"} or key in current_keys:
                continue
            state = snapshot.state or {}
            await record_change_event(
                db,
                event_type=f"{snapshot.entity_type}.removed",
                entity_type=snapshot.entity_type,
                entity_id=snapshot.entity_id,
                entity_name=state.get("hostname") or state.get("email"),
                action="removed",
                severity="warning",
                source=state.get("source") or "sec360",
                before=state,
            )
            await db.delete(snapshot)
            emitted += 1
    else:
        db.add(EntityStateSnapshot(
            entity_type=TRACKING_MARKER_TYPE,
            entity_id=TRACKING_MARKER_ID,
            state={"initialized_at": now.isoformat()},
            updated_at=now,
        ))

    await db.flush()
    return emitted
