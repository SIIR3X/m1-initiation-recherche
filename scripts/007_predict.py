"""
Prédit la vulnérabilité des fonctions extraites d'un fichier Java.

Usage: python3 007_predict.py <fichier.java>
"""

import os
import sys
import re
import pickle
import tempfile
import numpy as np
from tensorflow.keras.models import load_model
from tensorflow.keras.preprocessing.sequence import pad_sequences

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
from extract_snippets import extract_snippets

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

NOISE_PATTERNS = [
    r'IO\.logger\.log\([^;]+\);', r'IO\.writeLine\([^;]+\);',
    r'Level\.\w+', r'"Error[^"]*"',
    r'catch\s*\(\s*\w+\s+\w+\s*\)', r'finally\s*\{',
    r'\.close\s*\(\s*\);', r'if\s*\(\s*\w+\s*!=\s*null\s*\)',
]

def extract_features(snippet):
    return [1 if re.search(p, snippet, re.IGNORECASE) else 0 for _, p in FEATURES]

def preprocess(code):
    for p in NOISE_PATTERNS:
        code = re.sub(p, ' ', code, flags=re.IGNORECASE)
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

def predict(java_file):
    tmp_csv = tempfile.mktemp(suffix='.csv')
    extract_snippets(java_file, tmp_csv)

    import pandas as pd
    df = pd.read_csv(tmp_csv)
    os.remove(tmp_csv)

    with open('./data/processed/tokenizer.pkl', 'rb') as f:
        tokenizer = pickle.load(f)
    with open('./data/processed/stats.txt', 'r') as f:
        stats = dict(line.strip().split('=') for line in f)
    maxlen = int(stats['maxlen'])

    model = load_model('./data/processed/model_best.keras')

    print(f"\n{'='*60}")
    print(f"{'Fonction':<25} {'Score':>8}  {'Verdict'}")
    print(f"{'='*60}")

    for _, row in df.iterrows():
        processed = preprocess(row['code_snippet'])
        seq       = tokenizer.texts_to_sequences([processed])
        X_seq     = pad_sequences(seq, maxlen=maxlen, padding='post', truncating='post')
        X_feat    = np.array([extract_features(row['code_snippet'])])
        score     = model.predict([X_seq, X_feat], verbose=0)[0][0]
        verdict   = "🔴 VULNÉRABLE" if score >= 0.5 else "🟢 SÛR"
        print(f"{row['function_name']:<25} {score:>8.4f}  {verdict}")

    print(f"{'='*60}\n")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 007_predict.py <fichier.java>")
        sys.exit(1)
    predict(sys.argv[1])