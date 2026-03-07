INPUT_DIR  = data/raw/juliet/Java/src/testcases/CWE89_SQL_Injection
OUTPUT_CSV = data/processed/dataset.csv

convert:
	python3 scripts/convert_dataset.py $(INPUT_DIR) $(OUTPUT_CSV) --verbose
