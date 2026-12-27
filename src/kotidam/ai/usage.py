"""What the assistant has been doing lately, counted from the record of model calls."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

OUTCOMES = ("accepted", "abstained", "rejected", "blocked", "error")
# A model whose replies are discarded this often is worth a second look.
DISCARDED_WARNING_SHARE = 0.3
_ENOUGH_TO_JUDGE = 10
# A prompt's version, without its number, says which feature made the call.
FEATURES = {"ask": "questions about requirements", "finding-explain": "explaining a finding",
            "design-review": "suggesting threats", "tutor": "lesson tutor"}  # fmt: skip


def summary(connection: sqlite3.Connection, days: int = 30) -> dict[str, Any]:
    """Counts of model calls by how they ended, and the tokens used, over the last days."""
    since = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="seconds")
    counts = dict.fromkeys(OUTCOMES, 0)
    tokens = {"input": 0, "output": 0}
    for row in connection.execute(
        "SELECT outcome, COUNT(*) AS n, COALESCE(SUM(input_tokens), 0) AS i, "
        "COALESCE(SUM(output_tokens), 0) AS o FROM model_run WHERE at >= ? GROUP BY outcome",
        (since,),
    ):
        counts[row["outcome"]] = row["n"]
        tokens["input"] += row["i"]
        tokens["output"] += row["o"]
    by_day = [
        {"day": row["day"], "calls": row["n"], "discarded": row["rejected"],
         "blocked": row["blocked"]}
        for row in connection.execute(
            "SELECT substr(at, 1, 10) AS day, COUNT(*) AS n, "
            "SUM(outcome = 'rejected') AS rejected, SUM(outcome = 'blocked') AS blocked "
            "FROM model_run WHERE at >= ? GROUP BY day ORDER BY day",
            (since,),
        )
    ]  # fmt: skip
    by_feature = [
        {"feature": FEATURES.get(row["feature"], row["feature"]), "calls": row["n"],
         "input_tokens": row["i"], "output_tokens": row["o"]}
        for row in connection.execute(
            "SELECT rtrim(rtrim(prompt_version, '0123456789'), '-') AS feature, "
            "COUNT(*) AS n, COALESCE(SUM(input_tokens), 0) AS i, "
            "COALESCE(SUM(output_tokens), 0) AS o FROM model_run WHERE at >= ? "
            "GROUP BY feature ORDER BY feature",
            (since,),
        )
    ]  # fmt: skip
    by_project = [
        {"project_id": row["project_id"], "calls": row["n"], "input_tokens": row["i"],
         "output_tokens": row["o"]}
        for row in connection.execute(
            "SELECT project_id, COUNT(*) AS n, COALESCE(SUM(input_tokens), 0) AS i, "
            "COALESCE(SUM(output_tokens), 0) AS o FROM model_run WHERE at >= ? "
            "GROUP BY project_id ORDER BY n DESC, project_id",
            (since,),
        )
    ]  # fmt: skip
    answered = counts["accepted"] + counts["abstained"] + counts["rejected"]
    share = counts["rejected"] / answered if answered else 0.0
    warning = ""
    if answered >= _ENOUGH_TO_JUDGE and share >= DISCARDED_WARNING_SHARE:
        warning = (
            f"{counts['rejected']} of the model's last {answered} replies were discarded because "
            "they failed Kotidam's checks. A different model may do better."
        )
    return {
        "days": days,
        "calls": sum(counts.values()),
        "outcomes": counts,
        "tokens": tokens,
        "discarded_share": round(share, 3),
        "by_day": by_day,
        "by_feature": by_feature,
        "by_project": by_project,
        "warning": warning,
    }


def sentence(report: dict[str, Any]) -> str:
    """The summary as one line for a terminal."""
    if not report["calls"]:
        return f"No model calls in the last {report['days']} days."
    o = report["outcomes"]
    return (
        f"Last {report['days']} days: {report['calls']} model calls. {o['accepted']} shown, "
        f"{o['abstained']} had nothing to say, {o['rejected']} discarded by Kotidam's checks, "
        f"{o['blocked']} not sent because the text read like an instruction, {o['error']} failed. "
        f"Tokens: {report['tokens']['input']} in, {report['tokens']['output']} out."
    )
