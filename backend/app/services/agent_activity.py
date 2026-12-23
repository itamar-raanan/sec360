"""Source reporting activity, distinct from SEC360 inventory import times."""

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import SecurityAgent
from app.models.integration import IntegrationConfig
from app.models.puppet import PuppetNode
from app.models.system_settings import SystemSettings
from app.services.product_scope import normalize_product_tags


PRODUCT_LABELS = {"puppet": "Puppet", "sentinelone": "SentinelOne"}


def utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def latest_report(*values: datetime | None) -> datetime | None:
    timestamps = [utc(value) for value in values if value is not None]
    return max(timestamps) if timestamps else None


def iso(value: datetime | None) -> str | None:
    return utc(value).isoformat().replace("+00:00", "Z") if value else None


@dataclass
class AgentActivity:
    observations: dict[UUID, dict]
    integrations: dict[str, dict]
    threshold_hours: int

    def for_endpoint(self, endpoint_id: UUID, *, active: bool = True) -> dict:
        observations = self.observations.get(endpoint_id, {})
        sources = {}
        checks: dict[str, bool | None] = {}
        issues = []
        for product, label in PRODUCT_LABELS.items():
            source = {**self.integrations[product], **observations.get(product, {})}
            source.setdefault("present", False)
            source.setdefault("last_seen", None)
            source.setdefault("identifiers", [])
            sources[product] = source
            evaluable = active and source["ready"]
            checks[f"{product}_missing"] = not source["present"] if evaluable else None
            checks[f"{product}_timestamp_missing"] = (
                source["last_seen"] is None if evaluable and source["present"] else None
            )
            if checks[f"{product}_missing"]:
                issues.append(f"{label} is missing from the collected inventory.")
            elif checks[f"{product}_timestamp_missing"]:
                issues.append(f"{label} is present, but its reporting timestamp is unavailable.")

        puppet = sources["puppet"]
        s1 = sources["sentinelone"]
        gap_seconds = None
        lagging_product = None
        comparable = active and all(
            source["ready"] and source["present"] and source["last_seen"]
            for source in sources.values()
        )
        if comparable:
            puppet_time = datetime.fromisoformat(puppet["last_seen"].replace("Z", "+00:00"))
            s1_time = datetime.fromisoformat(s1["last_seen"].replace("Z", "+00:00"))
            gap_seconds = abs((puppet_time - s1_time).total_seconds())
            lagging_product = "puppet" if puppet_time < s1_time else "sentinelone" if s1_time < puppet_time else None
        checks["gap"] = gap_seconds > self.threshold_hours * 3600 if comparable else None
        if checks["gap"]:
            issues.append(
                f"{PRODUCT_LABELS[lagging_product]} reporting is {gap_seconds / 3600:.1f} hours behind "
                f"{'SentinelOne' if lagging_product == 'puppet' else 'Puppet'} "
                f"(threshold: {self.threshold_hours} hours)."
            )
        status = (
            "inactive" if not active else "missing" if any(checks[f"{key}_missing"] for key in PRODUCT_LABELS)
            else "timestamp_missing" if any(checks[f"{key}_timestamp_missing"] for key in PRODUCT_LABELS)
            else "gap" if checks["gap"] else "healthy" if comparable else "unavailable"
        )
        return {
            "status": status, "sources": sources, "checks": checks,
            "gap_seconds": gap_seconds, "lagging_product": lagging_product,
            "threshold_hours": self.threshold_hours,
            "message": " ".join(issues) if issues else (
                "Puppet and SentinelOne reporting times are within the configured threshold."
                if comparable else "Comparison requires reporting timestamps from both successfully synchronized integrations."
            ),
        }


async def load_agent_activity(db: AsyncSession, endpoint_ids=None) -> AgentActivity:
    """Batch-load source timestamps; never use synced_at as an agent heartbeat."""
    cfg = (await db.execute(select(SystemSettings).where(SystemSettings.id == 1))).scalar_one_or_none()
    tags = normalize_product_tags(cfg.endpoint_product_tags if cfg else None)
    integrations = {}
    configs = (await db.execute(
        select(
            IntegrationConfig.integration_type, IntegrationConfig.is_enabled,
            IntegrationConfig.status, IntegrationConfig.last_sync,
            IntegrationConfig.credentials.is_not(None).label("configured"),
            IntegrationConfig.records_synced.is_not(None).label("has_snapshot"),
        ).where(IntegrationConfig.integration_type.in_(PRODUCT_LABELS))
    )).all()
    by_product = {row.integration_type: row for row in configs}
    for product in PRODUCT_LABELS:
        row = by_product.get(product)
        enabled = bool(row and row.is_enabled and row.configured and (product == "puppet" or "S1" in tags))
        integrations[product] = {
            "enabled": enabled,
            # last_sync is also set on failed attempts, and testing the
            # connection can change status without collecting inventory.
            "ready": bool(enabled and row.status == "connected" and row.last_sync and row.has_snapshot),
            "integration_status": row.status if row else "unconfigured",
            "last_collected_at": iso(row.last_sync) if row else None,
        }
    observations = {}
    puppet_query = select(PuppetNode)
    s1_query = select(SecurityAgent).where(SecurityAgent.product_name == "sentinelone")
    if endpoint_ids is not None:
        puppet_query = puppet_query.where(PuppetNode.endpoint_id.in_(endpoint_ids))
        s1_query = s1_query.where(SecurityAgent.endpoint_id.in_(endpoint_ids))
    for node in (await db.execute(puppet_query)).scalars():
        if node.endpoint_id is None:
            continue
        observation = observations.setdefault(node.endpoint_id, {}).setdefault("puppet", {
            "present": True, "last_seen": None, "identifiers": [],
        })
        previous = datetime.fromisoformat(observation["last_seen"].replace("Z", "+00:00")) if observation["last_seen"] else None
        observation["last_seen"] = iso(latest_report(
            previous, node.report_timestamp, node.catalog_timestamp, node.facts_timestamp,
        ))
        observation["identifiers"].append(node.certname)
    for agent in (await db.execute(s1_query)).scalars():
        observation = observations.setdefault(agent.endpoint_id, {}).setdefault("sentinelone", {
            "present": True, "last_seen": None, "identifiers": [],
        })
        previous = datetime.fromisoformat(observation["last_seen"].replace("Z", "+00:00")) if observation["last_seen"] else None
        observation["last_seen"] = iso(latest_report(previous, agent.last_seen))
        if agent.source_id:
            observation["identifiers"].append(agent.source_id)
    return AgentActivity(
        observations=observations, integrations=integrations,
        threshold_hours=cfg.agent_connection_gap_hours if cfg else 24,
    )
