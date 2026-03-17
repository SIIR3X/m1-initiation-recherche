"""Apply small line localization fixes after model prediction."""

from __future__ import annotations

from typing import Dict, Iterable, Mapping, Sequence


_TAINTED_SINK_TAGS = {
    'LINE_EXEC_TAINTED',
    'LINE_EXEC_TAINTED_PREPARED',
    'LINE_EXEC_BATCH_TAINTED',
}


def refine_predicted_lines(
    predicted_lines: Iterable[int],
    line_tags: Mapping[int, Sequence[str]],
    max_backtrack: int = 5,
) -> list[int]:
    """Apply small local fixes to one predicted line list."""
    predicted = set(predicted_lines)
    tag_map: Dict[int, set[str]] = {line: set(tags) for line, tags in line_tags.items()}

    for sink_line in sorted(predicted):
        tags = tag_map.get(sink_line, set())
        if not tags.intersection(_TAINTED_SINK_TAGS):
            continue

        for candidate in range(sink_line - 1, max(0, sink_line - max_backtrack) - 1, -1):
            candidate_tags = tag_map.get(candidate, set())
            if 'LINE_SQL_TAINTED' in candidate_tags:
                predicted.add(candidate)
                break

    for line_number in list(predicted):
        if not tag_map.get(line_number):
            predicted.discard(line_number)

    for line_number in list(predicted):
        tags = tag_map.get(line_number, set())
        if 'LINE_SQL_TAINTED' not in tags or 'LINE_SQL_FROM_SQL_REF' not in tags:
            continue

        for candidate in range(line_number - 1, max(0, line_number - 3) - 1, -1):
            candidate_tags = tag_map.get(candidate, set())
            if 'LINE_SQL_SAFE' in candidate_tags or 'LINE_SQL_TAINTED' in candidate_tags:
                predicted.add(candidate)
                break

    return sorted(predicted)
