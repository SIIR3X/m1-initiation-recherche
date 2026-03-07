import pandas as pd
from datasets import Dataset


def load_data(train_file: str, val_file: str):
    train_df = pd.read_csv(train_file)
    val_df = pd.read_csv(val_file)

    train_dataset = Dataset.from_pandas(train_df[['code_snippet', 'is_vulnerable']]).rename_column('is_vulnerable', 'labels')
    val_dataset = Dataset.from_pandas(val_df[['code_snippet', 'is_vulnerable']]).rename_column('is_vulnerable', 'labels')

    return train_dataset, val_dataset


def tokenize(dataset, tokenizer, max_length: int):
    return dataset.map(
        lambda x: tokenizer(x['code_snippet'], truncation=True, padding='max_length', max_length=max_length),
        batched=True,
        remove_columns=['code_snippet']
    )
