import re
import torch
import pandas as pd
from tqdm import tqdm
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix, classification_report

from src.data_processing.parser import extract_java_functions


def load_model(model_dir: str):
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir)
    device = 'cuda' if torch.cuda.is_available() else 'cpu'
    model.to(device)
    model.eval()
    return tokenizer, model, device


def preprocess(code: str) -> str:
    functions = extract_java_functions(code)
    if functions:
        return ' '.join(f['body'] for f in functions)
    return code


def predict(code: str, tokenizer, model, device) -> dict:
    code = preprocess(code)
    inputs = tokenizer(code, truncation=True, padding='max_length', max_length=512, return_tensors='pt')
    inputs = {k: v.to(device) for k, v in inputs.items()}

    with torch.no_grad():
        logits = model(**inputs).logits
        probs = torch.softmax(logits, dim=-1)[0]
        pred = torch.argmax(logits, dim=-1).item()

    result = {'prediction': pred, 'confidence': probs[pred].item(),
              'prob_safe': probs[0].item(), 'prob_vulnerable': probs[1].item(),
              'vulnerable_line': None, 'fix_suggestion': None}

    if pred == 1:
        vuln = _extract_vulnerable_pattern(code)
        result['vulnerable_line'] = vuln
        result['fix_suggestion'] = _generate_fix(code, vuln)

    return result


def evaluate_on_test_set(model_dir: str, test_file: str) -> dict:
    tokenizer, model, device = load_model(model_dir)
    df = pd.read_csv(test_file)

    results = [predict(code, tokenizer, model, device) for code in tqdm(df['code_snippet'], desc="Evaluation")]
    predictions = [r['prediction'] for r in results]
    confidences = [r['confidence'] for r in results]
    true_labels = df['is_vulnerable'].values

    accuracy = accuracy_score(true_labels, predictions)
    precision, recall, f1, _ = precision_recall_fscore_support(true_labels, predictions, average='binary')
    cm = confusion_matrix(true_labels, predictions)
    tn, fp, fn, tp = cm.ravel()

    print(f"\nAccuracy:  {accuracy:.4f} | Precision: {precision:.4f} | Recall: {recall:.4f} | F1: {f1:.4f}")
    print(f"TN: {tn} | FP: {fp} | FN: {fn} | TP: {tp}")
    print(f"Confiance moyenne: {sum(confidences)/len(confidences):.4f}")
    print(classification_report(true_labels, predictions, target_names=['Securise', 'Vulnerable'], digits=4))

    _print_errors(df, predictions, confidences)

    return {'accuracy': accuracy, 'precision': precision, 'recall': recall, 'f1': f1, 'confusion_matrix': cm.tolist()}


def _print_errors(df, predictions, confidences):
    errors_df = df.copy()
    errors_df['prediction'] = predictions
    errors_df['confidence'] = confidences

    for label, name in [(0, 'FAUX POSITIFS'), (1, 'FAUX NEGATIFS')]:
        subset = errors_df[(errors_df['is_vulnerable'] == label) & (errors_df['prediction'] == 1 - label)]
        if len(subset):
            print(f"\n{name} ({len(subset)}):")
            for _, row in subset.head(3).iterrows():
                print(f"  {row['code_snippet'][:200]}... (confidence: {row['confidence']:.4f})")


def _extract_vulnerable_pattern(code: str):
    for pattern in [
        r'(\.execute(?:Query|Update)?\s*\([^)]*["\'][^"\']*\+[^)]*\))',
        r'(\.prepareStatement\s*\([^)]*["\'][^"\']*\+[^)]*\))',
        r'(String\s+\w+\s*=\s*["\'][^"\']*\+[^;]+;)',
    ]:
        match = re.search(pattern, code)
        if match:
            return match.group(0)
    return None


def _generate_fix(code: str, vulnerable_line: str):
    if not vulnerable_line:
        return None
    var = _extract_var(vulnerable_line)
    if '.prepareStatement' in vulnerable_line:
        return (f"Variable '{var}' concaténée dans prepareStatement(). "
                f"Utiliser des placeholders (?) : conn.prepareStatement(\"... WHERE name=?\"); stmt.setString(1, {var});")
    return (f"Variable '{var}' concaténée. Utiliser PreparedStatement : "
            f"conn.prepareStatement(\"... WHERE id=?\"); pstmt.setString(1, {var});")


def _extract_var(line: str) -> str:
    for pattern in [r'\+\s*(\w+)\s*\+', r'"\s*\+\s*(\w+)', r'(\w+)\s*\+\s*"']:
        match = re.search(pattern, line)
        if match:
            var = match.group(1)
            if var not in ('result', 'rowCount', 'Level', 'WARNING'):
                return var
    return 'variable'
