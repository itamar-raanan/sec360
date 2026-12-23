from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.collectors.puppet import PuppetCollector
from app.collectors.sentinelone import SentinelOneCollector
from app.models.agent import SecurityAgent
from app.models.endpoint import Endpoint
from app.models.puppet import PuppetNode


pytestmark = pytest.mark.asyncio


async def test_puppet_parses_reporting_times_in_utc_and_rejects_invalid_values():
    assert PuppetCollector._parse_datetime("2026-12-23T12:00:00Z") == datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
    assert PuppetCollector._parse_datetime("2026-12-23T14:00:00+02:00") == datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
    assert PuppetCollector._parse_datetime("2026-12-23T12:00:00") == datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
    for invalid in (None, "", "invalid", 123):
        assert PuppetCollector._parse_datetime(invalid) is None


async def test_puppet_uses_latest_source_activity_and_never_import_time(db_session):
    collector = PuppetCollector({"base_url": "https://puppet.example.test"}, db_session)
    imported = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
    await collector._upsert_nodes([{
        "certname": "reporting.example.test",
        "report_timestamp": "2026-12-20T12:00:00Z",
        "catalog_timestamp": "2026-12-21T12:00:00Z",
        "facts_timestamp": "2026-12-22T12:00:00Z",
    }], [], imported)
    node = await db_session.get(PuppetNode, "reporting.example.test")
    endpoint = await db_session.get(Endpoint, node.endpoint_id)
    assert endpoint.last_seen.replace(tzinfo=timezone.utc) == datetime(2026, 12, 22, 12, tzinfo=timezone.utc)
    assert node.synced_at.replace(tzinfo=timezone.utc) == imported
    await collector._upsert_nodes([{"certname": "reporting.example.test"}], [], imported)
    assert node.report_timestamp is None
    assert endpoint.last_seen is None


async def test_sentinelone_does_not_invent_last_active_from_sync_time(db_session):
    collector = SentinelOneCollector(credentials={"api_key": "test"}, db=db_session)
    try:
        await collector._upsert_agents([{"id": "s1-missing-time", "computerName": "s1-device", "isActive": True}])
    finally:
        await collector.client.aclose()
    agent = (await db_session.execute(select(SecurityAgent))).scalar_one()
    endpoint = await db_session.get(Endpoint, agent.endpoint_id)
    assert agent.last_seen is None
    assert endpoint.last_seen is None
