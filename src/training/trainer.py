import torch
from transformers import (
    AutoTokenizer, AutoModelForSequenceClassification,
    TrainingArguments, Trainer, EarlyStoppingCallback
)
from .dataset import load_data, tokenize
from .metrics import compute_metrics
from . import config


def train_model(train_file: str, val_file: str, output_dir: str = config.OUTPUT_DIR, **kwargs):
    cfg = {
        'model_name': config.MODEL_NAME,
        'max_length': config.MAX_LENGTH,
        'batch_size': config.BATCH_SIZE,
        'learning_rate': config.LEARNING_RATE,
        'num_epochs': config.NUM_EPOCHS,
        'weight_decay': config.WEIGHT_DECAY,
        **kwargs
    }

    device = 'cuda' if torch.cuda.is_available() else 'cpu'
    print(f"Device: {device}")

    tokenizer = AutoTokenizer.from_pretrained(cfg['model_name'])
    model = AutoModelForSequenceClassification.from_pretrained(cfg['model_name'], num_labels=2)

    train_dataset, val_dataset = load_data(train_file, val_file)
    tokenized_train = tokenize(train_dataset, tokenizer, cfg['max_length'])
    tokenized_val = tokenize(val_dataset,   tokenizer, cfg['max_length'])

    args = TrainingArguments(
        output_dir=output_dir,
        eval_strategy='epoch',
        save_strategy='epoch',
        learning_rate=cfg['learning_rate'],
        per_device_train_batch_size=cfg['batch_size'],
        per_device_eval_batch_size=cfg['batch_size'],
        num_train_epochs=cfg['num_epochs'],
        weight_decay=cfg['weight_decay'],
        load_best_model_at_end=True,
        metric_for_best_model='f1',
        save_total_limit=2,
        logging_steps=50,
        report_to='none',
    )

    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=tokenized_train,
        eval_dataset=tokenized_val,
        compute_metrics=compute_metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=2)]
    )

    trainer.train()
    metrics = trainer.evaluate()

    trainer.save_model(output_dir)
    tokenizer.save_pretrained(output_dir)

    return metrics
