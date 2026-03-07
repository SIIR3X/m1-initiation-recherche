INPUT_DIR = data/raw/juliet/Java/src/testcases/CWE89_SQL_Injection
OUTPUT_CSV = data/processed/dataset.csv
TRAIN_CSV = data/processed/dataset_train.csv
VAL_CSV = data/processed/dataset_val.csv

convert:
	python scripts/convert_dataset.py $(INPUT_DIR) $(OUTPUT_CSV) --verbose

split:
	python scripts/split_dataset.py $(OUTPUT_CSV)

train:
	python scripts/train.py --train $(TRAIN_CSV) --val $(VAL_CSV)

prepare: convert split
all: prepare train