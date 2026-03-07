import os
import pandas as pd
from typing import Dict, Any
from sklearn.model_selection import train_test_split


def split_dataset(input_csv: str, train=0.8, val=0.1, test=0.1, random_state=42) -> Dict[str, Any]:
    if abs(train + val + test - 1.0) > 0.001:
        raise ValueError("La somme des ratios doit être égale à 1.0")

    df = pd.read_csv(input_csv)
    stratify = df['is_vulnerable'] if 'is_vulnerable' in df.columns else None

    train_df, temp_df = train_test_split(df, test_size=val + test, random_state=random_state, stratify=stratify)
    val_df, test_df = train_test_split(
        temp_df,
        test_size=test / (val + test),
        random_state=random_state,
        stratify=temp_df['is_vulnerable'] if stratify is not None else None
    )

    out_dir = os.path.dirname(input_csv) or '.'
    base = os.path.splitext(os.path.basename(input_csv))[0]
    paths = {k: os.path.join(out_dir, f"{base}_{k}.csv") for k in ('train', 'val', 'test')}

    train_df.to_csv(paths['train'], index=False)
    val_df.to_csv(paths['val'], index=False)
    test_df.to_csv(paths['test'], index=False)

    return {
        'total': len(df),
        'train': len(train_df), 'train_file': paths['train'],
        'val': len(val_df),     'val_file': paths['val'],
        'test': len(test_df),   'test_file': paths['test'],
    }
