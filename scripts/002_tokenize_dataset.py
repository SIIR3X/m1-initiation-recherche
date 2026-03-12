"""
Produit à la fois les séquences (BiLSTM) et les features binaires (MLP).

Produit :
  - X_seq.npy      : séquences paddées (n_samples, maxlen)
  - X_feat.npy     : features binaires (n_samples, n_features)
  - y.npy          : labels
  - tokenizer.pkl
  - features.pkl
  - stats.txt

Usage: python3 002_tokenize_dataset.py <dataset.csv> [--maxlen 150]
"""

import os
import re
import sys
import pickle
import numpy as np
import pandas as pd
from tensorflow.keras.preprocessing.text import Tokenizer
from tensorflow.keras.preprocessing.sequence import pad_sequences


# ---------------------------------------------------------------------------
# Features binaires
# ---------------------------------------------------------------------------

FEATURES = [
    ('concat_in_query',   r'(executeQuery|executeUpdate|executeBatch|\.execute)\s*\([^)]*\+'),
    ('string_concat',     r'"\s*\+\s*\w|\w\s*\+\s*"'),
    ('create_statement',  r'createStatement\s*\(\s*\)'),
    ('execute_direct',    r'(executeQuery|executeUpdate|\.execute)\s*\(\s*"'),
    ('prepare_statement', r'prepareStatement\s*\('),
    ('bound_param',       r'=\s*\?|"\s*\?\s*"|\?\s*[,)]'),
    ('set_string',        r'setString\s*\('),
    ('set_int',           r'setInt\s*\('),
    ('set_param_any',     r'set(String|Int|Long|Double|Float|Object)\s*\('),
    ('has_select',        r'\bSELECT\b'),
    ('has_insert',        r'\bINSERT\b'),
    ('has_update',        r'\bUPDATE\b'),
    ('has_delete',        r'\bDELETE\b'),
    ('has_execute_query', r'\.executeQuery\s*\('),
    ('has_execute_update',r'\.executeUpdate\s*\('),
    ('has_execute_batch', r'\.executeBatch\s*\('),
    ('has_execute',       r'\.execute\s*\('),
    ('has_result_set',    r'ResultSet'),
    ('has_try_catch',     r'\btry\s*\{'),
]

def extract_features(snippet: str) -> list:
    return [1 if re.search(p, snippet, re.IGNORECASE) else 0 for _, p in FEATURES]


# ---------------------------------------------------------------------------
# Tokenisation orientée Java/SQL
# ---------------------------------------------------------------------------

NOISE_PATTERNS = [
    r'IO\.logger\.log\([^;]+\);',
    r'IO\.writeLine\([^;]+\);',
    r'Level\.\w+',
    r'"Error[^"]*"',
    r'catch\s*\(\s*\w+\s+\w+\s*\)',
    r'finally\s*\{',
    r'\.close\s*\(\s*\);',
    r'if\s*\(\s*\w+\s*!=\s*null\s*\)',
]

def preprocess(code: str) -> str:
    for pattern in NOISE_PATTERNS:
        code = re.sub(pattern, ' ', code, flags=re.IGNORECASE)
    code = re.sub(r'"([^"]*SELECT[^"]*)"', ' SQL_SELECT ', code, flags=re.IGNORECASE)
    code = re.sub(r'"([^"]*INSERT[^"]*)"', ' SQL_INSERT ', code, flags=re.IGNORECASE)
    code = re.sub(r'"([^"]*UPDATE[^"]*)"', ' SQL_UPDATE ', code, flags=re.IGNORECASE)
    code = re.sub(r'"([^"]*DELETE[^"]*)"', ' SQL_DELETE ', code, flags=re.IGNORECASE)
    code = re.sub(r'=\s*\?', ' EQ_BOUND_PARAM ', code)
    code = re.sub(r'\?', ' BOUND_PARAM ', code)
    code = re.sub(r'\+', ' CONCAT ', code)
    code = re.sub(r'"[^"]*"', ' STR ', code)
    code = re.sub(r"'[^']*'", ' STR ', code)
    code = re.sub(r'\b\d+\b', ' NUM ', code)
    code = re.sub(r'[;{}\[\]]', ' ', code)
    code = re.sub(r'[(),]', ' ', code)
    code = re.sub(r'\.', ' DOT ', code)
    return ' '.join(code.split())


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def tokenize(csv_path: str, maxlen: int) -> None:
    df = pd.read_csv(csv_path)
    print(f"Dataset charge     : {len(df)} entrees")
    print(f"  Vulnerables (1)  : {df['is_vulnerable'].sum()}")
    print(f"  Sures (0)        : {(df['is_vulnerable'] == 0).sum()}")

    # Séquences
    df['code_processed'] = df['code_snippet'].apply(preprocess)
    tokenizer = Tokenizer()
    tokenizer.fit_on_texts(df['code_processed'])
    sequences = tokenizer.texts_to_sequences(df['code_processed'])
    vocab_size = len(tokenizer.word_index) + 1

    lengths = [len(s) for s in sequences]
    print(f"\nVocabulaire        : {vocab_size} tokens")
    print(f"95e percentile     : {int(np.percentile(lengths, 95))}  (maxlen utilise: {maxlen})")

    X_seq = pad_sequences(sequences, maxlen=maxlen, padding='post', truncating='post')

    # Features binaires
    feature_names = [name for name, _ in FEATURES]
    X_feat = np.array([extract_features(s) for s in df['code_snippet']])

    y = df['is_vulnerable'].values

    print(f"\nShape X_seq        : {X_seq.shape}")
    print(f"Shape X_feat       : {X_feat.shape}")

    # Sauvegarde
    output_dir = os.path.dirname(csv_path) or '.'
    np.save(os.path.join(output_dir, 'X_seq.npy'),  X_seq)
    np.save(os.path.join(output_dir, 'X_feat.npy'), X_feat)
    np.save(os.path.join(output_dir, 'y.npy'),      y)

    with open(os.path.join(output_dir, 'tokenizer.pkl'), 'wb') as f:
        pickle.dump(tokenizer, f)
    with open(os.path.join(output_dir, 'features.pkl'), 'wb') as f:
        pickle.dump(feature_names, f)

    stats = (
        f"vocab_size={vocab_size}\n"
        f"maxlen={maxlen}\n"
        f"n_features={len(feature_names)}\n"
        f"total_samples={len(df)}\n"
        f"vulnerable={df['is_vulnerable'].sum()}\n"
        f"safe={(df['is_vulnerable'] == 0).sum()}\n"
    )
    with open(os.path.join(output_dir, 'stats.txt'), 'w') as f:
        f.write(stats)

    print(f"\nFichiers produits  : X_seq.npy, X_feat.npy, y.npy, tokenizer.pkl, features.pkl, stats.txt")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 002_tokenize_dataset.py <dataset.csv> [--maxlen 150]")
        sys.exit(1)
    maxlen = 150
    for i, arg in enumerate(sys.argv):
        if arg == '--maxlen' and i + 1 < len(sys.argv):
            maxlen = int(sys.argv[i + 1])
    tokenize(sys.argv[1], maxlen)