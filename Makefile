PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
LOCALIZATION_TOTAL ?= 4000

download:
	bash scripts/00_download_dataset.sh

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -name ".ipynb_checkpoints" -exec rm -rf {} +
	rm -f data/processed/*
	rm -f models/*

build_dataset:
	$(PYTHON) scripts/01_build_dataset.py ./data/raw/CWE89_SQL_Injection/ ./data/processed/localization_dataset.csv --n_total $(LOCALIZATION_TOTAL)

tokenize:
	$(PYTHON) scripts/02_tokenize_dataset.py ./data/processed/localization_dataset.csv --maxlen 256 --radius 2

grid_search:
	$(PYTHON) scripts/03_grid_search.py --cell_type lstm --epochs 50 --batch_size 2048 \
		--embedding_dims 8,16 --rnn_units_grid 64,128 --dropouts 0.1,0.2,0.3 \
		--learning_rates 0.001 --seed 57

evaluate:
	$(PYTHON) scripts/04_evaluate_model.py

predict:
	$(PYTHON) scripts/05_predict.py $(or $(FILE),data/samples/TestFunctions.java)

pipeline:
	make build_dataset && make tokenize && make grid_search && make evaluate
