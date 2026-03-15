download:
	bash scripts/00_download_dataset.sh

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -name ".ipynb_checkpoints" -exec rm -rf {} +
	rm -f data/processed/*
	rm -f models/*

build_dataset:
	python3 scripts/01_build_dataset.py ./data/raw/CWE89_SQL_Injection/ ./data/processed/dataset.csv --n_total 10000 --safe_pct 50

tokenize:
	python3 scripts/02_tokenize_dataset.py ./data/processed/dataset.csv --maxlen 150

grid_search:
	python3 scripts/03_grid_search.py --epochs 30 --batch_size 32

evaluate:
	python3 scripts/04_evaluate_model.py

predict:
	python3 scripts/05_predict.py $(or $(FILE),data/samples/TestFunctions.java) --include_sql_without_sink

pipeline:
	make build_dataset && make tokenize && make grid_search && make evaluate
