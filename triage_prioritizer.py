"""Prioritize offline workbench JSON findings; heuristic, not incident confirmation."""
import argparse
import json
from collections import Counter
from pathlib import Path

SEVERITY_POINTS = {"high": 4, "medium": 2, "low": 1}

def prioritize(report):
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("Expected a workbench JSON object with a findings list")
    grouped = {}
    for finding in report["findings"]:
        if not isinstance(finding, dict):
            raise ValueError("Each finding must be an object")
        entity, severity = finding.get("entity"), finding.get("severity")
        if not isinstance(entity, str) or not entity.strip() or severity not in SEVERITY_POINTS:
            raise ValueError("Finding needs a nonempty entity and recognized severity")
        finding_id = finding.get("id")
        category = finding.get("category")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("Finding needs a nonempty ID")
        if not isinstance(category, str) or not category.strip():
            raise ValueError("Finding needs a nonempty category")
        item = grouped.setdefault(entity, {"entity": entity, "finding_ids": [], "categories": [],
                                           "score": 0, "_seen": {}})
        signature = (severity, category)
        if finding_id in item["_seen"]:
            if item["_seen"][finding_id] != signature:
                raise ValueError(f"Conflicting details for finding ID: {finding_id}")
            continue  # Replayed findings must not inflate the analyst review score.
        item["_seen"][finding_id] = signature
        item["finding_ids"].append(finding_id)
        item["categories"].append(category)
        item["score"] += SEVERITY_POINTS[severity]
    queue = []
    for item in grouped.values():
        item.pop("_seen")
        categories = sorted(set(item.pop("categories")))
        item["finding_ids"] = sorted(set(item["finding_ids"]))
        item["score"] += max(0, len(categories) - 1)
        item["categories"] = categories
        item["priority"] = "urgent review" if item["score"] >= 8 else "review" if item["score"] >= 4 else "routine"
        queue.append(item)
    queue.sort(key=lambda row: (-row["score"], row["entity"]))
    return {"source_findings": len(report["findings"]), "entities": queue,
            "priority_counts": dict(sorted(Counter(x["priority"] for x in queue).items())),
            "disclaimer": "Rule-based review ordering; no finding establishes malicious activity."}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workbench_json", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = prioritize(json.loads(args.workbench_json.read_text(encoding="utf-8")))
        output = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

if __name__ == "__main__":
    main()
