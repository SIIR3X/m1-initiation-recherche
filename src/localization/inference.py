"""Line-level inference shared by the localization scripts and the pipeline."""

from __future__ import annotations

import tensorflow as tf

from src.dataset.tokenizer import encode
from src.localization.labels import analyze_function_lines
from src.localization.postprocessing import refine_predicted_lines
from src.localization.preprocessing import (
    build_function_context_tokens,
    build_line_context_text,
    should_keep_line,
    tokenize_function_source_lines,
)


def load_stats(path) -> dict[str, int]:
    """Load the numeric values of a stats file (key=value per line)."""
    with open(path, encoding='utf-8') as file_obj:
        return {key: int(value) for key, value in (line.strip().split('=') for line in file_obj if '=' in line)}


def predict_function_lines(
    model: tf.keras.Model,
    tokenizer,
    stats: dict[str, int],
    function: dict[str, object],
    threshold: float = 0.5,
) -> list[int]:
    """Predict the vulnerable lines of one function (numbered from its signature)."""
    analysis = analyze_function_lines(function)
    line_tokens = tokenize_function_source_lines(function['source'])
    function_tokens = build_function_context_tokens(function['body'])
    kept_lines: list[int] = []
    texts: list[str] = []

    for line_number, source_line in enumerate(function['source'].splitlines(), 1):
        tokens = line_tokens[line_number - 1] if line_number - 1 < len(line_tokens) else []
        if not should_keep_line(source_line, tokens):
            continue
        kept_lines.append(line_number)
        texts.append(
            build_line_context_text(
                line_tokens,
                line_number,
                radius=stats['radius'],
                function_tokens=function_tokens,
                line_tags=analysis.line_tags,
            )
        )

    if not texts:
        return []

    scores = model.predict(encode(tokenizer, texts, stats['maxlen']), verbose=0).flatten()
    predicted_lines = [line for line, score in zip(kept_lines, scores) if score >= threshold]
    return refine_predicted_lines(predicted_lines, analysis.line_tags)
