INPUT_DIR = data/raw/juliet/Java/src/testcases/CWE89_SQL_Injection
OUTPUT_CSV = data/processed/dataset.csv
TRAIN_CSV = data/processed/dataset_train.csv
VAL_CSV = data/processed/dataset_val.csv
TEST_CSV = data/processed/dataset_test.csv
MODEL_DIR = models/sql-injection-detector
SNIPPET = snippet.java

convert:
	python scripts/convert_dataset.py $(INPUT_DIR) $(OUTPUT_CSV) --verbose

split:
	python scripts/split_dataset.py $(OUTPUT_CSV)

train:
	python scripts/train.py --train $(TRAIN_CSV) --val $(VAL_CSV) --output $(MODEL_DIR)

evaluate:
	python scripts/evaluate.py --model $(MODEL_DIR) --test $(TEST_CSV)

predict:
	python scripts/evaluate.py --model $(MODEL_DIR) --file $(SNIPPET)

prepare: convert split
all: prepare train evaluate
