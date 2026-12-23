from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.models.agent import SecurityAgent
from app.models.change_event import ChangeEvent, SiemDelivery
from app.models.endpoint import Endpoint
from app.models.integration import IntegrationConfig
from app.models.puppet import PuppetNode
from app.models.system_settings import SystemSettings
from app.services.agent_activity import load_agent_activity
from app.services.change_tracking import capture_inventory_changes


pytestmark = pytest.mark.asyncio
NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)


async def _seed(db, *, s1_hours=0, puppet_hours=0):
    endpoint = Endpoint(hostname="reporting-device", source="jumpcloud")
    db.add(endpoint)
    await db.flush()
    puppet = PuppetNode(
        certname="reporting-device.example.test", endpoint_id=endpoint.id,
        report_timestamp=NOW - timedelta(hours=puppet_hours), synced_at=NOW,
    )
    s1 = SecurityAgent(
        endpoint_id=endpoint.id, product_name="sentinelone", source_id="s1-device",
        last_seen=NOW - timedelta(hours=s1_hours), status="inactive",
    )
    configs = {
        product: IntegrationConfig(
            integration_type=product, display_name=product,
            credentials={"configured": True}, is_enabled=True,
            status="connected", last_sync=NOW, records_synced="1",
        )
        for product in ("puppet", "sentinelone")
    }
    db.add_all([puppet, s1, *configs.values()])
    await db.flush()
    return endpoint, puppet, s1, configs


async def _events(db):
    return (await db.execute(select(ChangeEvent).order_by(ChangeEvent.timestamp))).scalars().all()


async def test_gap_and_recovery_are_logged_once_with_source_times_and_siem_delivery(db_session):
    endpoint, puppet, s1, _ = await _seed(db_session, s1_hours=48)
    assert await capture_inventory_changes(db_session) == 1
    assert await capture_inventory_changes(db_session) == 0
    event = (await _events(db_session))[0]
    assert event.event_type == "endpoint.agent_connection_gap"
    assert event.details["lagging_product"] == "sentinelone"
    assert event.details["gap_seconds"] == 48 * 3600
    assert event.details["puppet_last_seen"] == "2026-12-23T12:00:00Z"
    assert event.details["sentinelone_last_seen"] == "2026-12-21T12:00:00Z"
    delivery = (await db_session.execute(select(SiemDelivery))).scalar_one()
    assert delivery.payload["message"] == event.details["message"]
    assert delivery.payload["sec360"]["change"]["details"]["gap_seconds"] == 48 * 3600
    assert delivery.payload["host"]["id"] == str(endpoint.id)

    # Advancing the already newer source must not produce one event per sync.
    puppet.report_timestamp = NOW + timedelta(hours=1)
    assert await capture_inventory_changes(db_session) == 0
    s1.last_seen = NOW
    assert await capture_inventory_changes(db_session) == 1
    assert (await _events(db_session))[-1].event_type == "endpoint.agent_connection_gap_resolved"
    assert await capture_inventory_changes(db_session) == 0


async def test_gap_detects_puppet_lag_and_uses_strict_24_hour_threshold(db_session):
    _, puppet, s1, _ = await _seed(db_session, puppet_hours=24)
    assert await capture_inventory_changes(db_session) == 0
    puppet.report_timestamp -= timedelta(seconds=1)
    assert await capture_inventory_changes(db_session) == 1
    event = (await _events(db_session))[0]
    assert event.details["lagging_product"] == "puppet"
    # A direction reversal is meaningful, even when neither gap is healthy.
    puppet.report_timestamp = NOW
    s1.last_seen = NOW - timedelta(hours=48)
    assert await capture_inventory_changes(db_session) == 1
    assert (await _events(db_session))[-1].details["lagging_product"] == "sentinelone"


@pytest.mark.parametrize("product", ["puppet", "sentinelone"])
async def test_missing_agent_and_reappearance_have_clear_deduplicated_events(db_session, product):
    endpoint, puppet, s1, _ = await _seed(db_session)
    assert await capture_inventory_changes(db_session) == 0
    await db_session.delete(puppet if product == "puppet" else s1)
    assert await capture_inventory_changes(db_session) == 1
    event = (await _events(db_session))[0]
    assert event.event_type == "endpoint.product_missing"
    assert event.details["product"] == event.source == product
    assert event.before["present"] is True
    assert event.after["present"] is False
    assert event.before["last_seen"] == "2026-12-23T12:00:00Z"
    assert "successfully collected inventory" in event.details["message"]
    assert await capture_inventory_changes(db_session) == 0
    if product == "puppet":
        db_session.add(PuppetNode(
            certname="reporting-device.example.test", endpoint_id=endpoint.id,
            report_timestamp=NOW, synced_at=NOW,
        ))
    else:
        db_session.add(SecurityAgent(
            endpoint_id=endpoint.id, product_name="sentinelone", source_id="s1-device", last_seen=NOW,
        ))
    assert await capture_inventory_changes(db_session) == 1
    assert (await _events(db_session))[-1].event_type == "endpoint.product_added"
    assert await capture_inventory_changes(db_session) == 0


async def test_collector_failure_is_not_a_missing_agent_or_a_gap_recovery(db_session):
    endpoint, puppet, s1, configs = await _seed(db_session, s1_hours=48)
    assert await capture_inventory_changes(db_session) == 1
    configs["puppet"].status = "error"
    await db_session.delete(puppet)
    s1.last_seen = NOW
    assert await capture_inventory_changes(db_session) == 0
    activity = await load_agent_activity(db_session)
    assert activity.for_endpoint(endpoint.id)["checks"]["puppet_missing"] is None
    configs["puppet"].status = "connected"
    db_session.add(PuppetNode(
        certname="reporting-device.example.test", endpoint_id=endpoint.id,
        report_timestamp=NOW, synced_at=NOW,
    ))
    assert await capture_inventory_changes(db_session) == 1
    assert (await _events(db_session))[-1].event_type == "endpoint.agent_connection_gap_resolved"


async def test_import_time_never_substitutes_for_unknown_puppet_reporting_time(db_session):
    endpoint, puppet, _, _ = await _seed(db_session)
    puppet.report_timestamp = None
    assert await capture_inventory_changes(db_session) == 1
    event = (await _events(db_session))[0]
    assert event.event_type == "endpoint.agent_timestamp_missing"
    assert event.details["product"] == "puppet"
    activity = (await load_agent_activity(db_session)).for_endpoint(endpoint.id)
    assert activity["sources"]["puppet"]["present"] is True
    assert activity["sources"]["puppet"]["last_seen"] is None
    assert activity["gap_seconds"] is None
    assert await capture_inventory_changes(db_session) == 0
    puppet.facts_timestamp = NOW
    assert await capture_inventory_changes(db_session) == 1
    assert (await _events(db_session))[-1].event_type == "endpoint.agent_timestamp_restored"


@pytest.mark.parametrize("disposition", ["ignored", "decommissioned"])
async def test_inactive_endpoint_dispositions_do_not_raise_health_warnings(db_session, disposition):
    endpoint, _, _, _ = await _seed(db_session, s1_hours=100)
    endpoint.lifecycle_state = disposition
    endpoint.is_active = False
    assert await capture_inventory_changes(db_session) == 0


@pytest.mark.parametrize("unavailable", ["disabled", "never_synced", "error", "failed_then_tested"])
async def test_unavailable_integration_is_not_reported_as_a_missing_agent(db_session, unavailable):
    _, puppet, _, configs = await _seed(db_session)
    await db_session.delete(puppet)
    if unavailable == "disabled":
        configs["puppet"].is_enabled = False
    elif unavailable == "never_synced":
        configs["puppet"].last_sync = None
    elif unavailable == "failed_then_tested":
        # A failed initial sync stamps last_sync; a subsequent connection
        # test sets connected, but neither has collected a valid inventory.
        configs["puppet"].records_synced = None
    else:
        configs["puppet"].status = "error"
    assert await capture_inventory_changes(db_session) == 0


async def _headers(client):
    response = await client.post("/api/auth/login", json={"email": "admin@test.local", "password": "Admin123!"})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def test_endpoint_api_and_change_log_show_source_reporting_data(client, db_session, admin_user):
    endpoint, puppet, _, _ = await _seed(db_session, s1_hours=48)
    puppet.facts_timestamp = NOW + timedelta(hours=1)
    await capture_inventory_changes(db_session)
    headers = await _headers(client)
    response = await client.get("/api/endpoints", headers=headers)
    assert response.status_code == 200
    item = next(item for item in response.json() if item["id"] == str(endpoint.id))
    assert datetime.fromisoformat(item["puppet_last_seen"].replace("Z", "+00:00")) == NOW + timedelta(hours=1)
    assert item["puppet_managed"] is True
    assert item["agent_connection_health"]["gap_seconds"] == 49 * 3600
    log = await client.get("/api/settings/change-events?category=agents", headers=headers)
    assert log.status_code == 200
    assert [item["event_type"] for item in log.json()["items"]] == ["endpoint.agent_connection_gap"]


async def test_existing_missing_agent_is_visible_on_first_health_observation(client, db_session, admin_user):
    _, puppet, _, _ = await _seed(db_session)
    await db_session.delete(puppet)
    assert await capture_inventory_changes(db_session) == 1
    headers = await _headers(client)
    response = await client.get("/api/settings/change-events?category=agents", headers=headers)
    assert response.status_code == 200
    item = response.json()["items"][0]
    assert item["event_type"] == "endpoint.product_missing"
    assert item["details"]["product"] == "puppet"


async def test_reporting_gap_threshold_is_configurable_and_validated(client, db_session, admin_user):
    await _seed(db_session, s1_hours=12)
    assert await capture_inventory_changes(db_session) == 0
    headers = await _headers(client)
    response = await client.get("/api/settings/system", headers=headers)
    assert response.json()["agent_connection_gap_hours"] == 24
    response = await client.put("/api/settings/system", headers=headers, json={"agent_connection_gap_hours": 6})
    assert response.status_code == 200
    assert response.json()["agent_connection_gap_hours"] == 6
    assert (await _events(db_session))[-1].event_type == "endpoint.agent_connection_gap"
    for invalid in (0, 721):
        response = await client.put("/api/settings/system", headers=headers, json={"agent_connection_gap_hours": invalid})
        assert response.status_code == 422
