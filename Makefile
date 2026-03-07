INPUT_DIR  = data/raw/juliet/Java/src/testcases/CWE89_SQL_Injection
OUTPUT_CSV = data/processed/dataset.csv

convert:
	python scripts/convert_dataset.py $(INPUT_DIR) $(OUTPUT_CSV) --verbose

split:
	python scripts/split_dataset.py $(OUTPUT_CSV)

prepare: convert split
