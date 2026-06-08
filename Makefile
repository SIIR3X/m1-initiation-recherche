PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
JULIET ?= ./data/raw/CWE89_SQL_Injection/
PROCESSED := ./data/processed

# Sizes and seeds recorded in the stats of the shipped models.
DETECTION_TOTAL ?= 10000
LOCALIZATION_TOTAL ?= 4000
SEED ?= 42

.PHONY: help download clean pipeline predict \
	detection-dataset detection-tokenize detection-train detection-evaluate detection-predict detection-run detection-pipeline \
	localization-dataset localization-tokenize localization-train localization-evaluate localization-predict localization-run localization-pipeline

help:
	@echo "download                 Juliet CWE-89 into data/raw"
	@echo "predict FILE=...         both models in sequence (shipped models)"
	@echo "detection-<step>         dataset, tokenize, train, evaluate, predict, run, pipeline"
	@echo "localization-<step>      dataset, tokenize, train, evaluate, predict, run, pipeline"
	@echo "pipeline                 rebuild data and retrain both models (results in data/processed)"
	@echo "clean                    caches and data/processed"

download:
	bash scripts/00_download_dataset.sh

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -name ".ipynb_checkpoints" -exec rm -rf {} +
	rm -f $(PROCESSED)/*

# Both models in sequence: detection, then localization of the flagged methods.
predict:
	$(PYTHON) scripts/predict.py $(or $(FILE),data/samples/TestFunctions_m1.java)

# Model 1: is a method vulnerable?
detection-dataset:
	$(PYTHON) scripts/detection/01_build_dataset.py $(JULIET) $(PROCESSED)/detection_dataset.csv --n_total $(DETECTION_TOTAL) --safe_pct 50 --seed $(SEED)

detection-tokenize:
	$(PYTHON) scripts/detection/02_tokenize_dataset.py $(PROCESSED)/detection_dataset.csv --maxlen 256 --seed $(SEED)

detection-train:
	$(PYTHON) scripts/detection/03_grid_search.py --cell_type lstm --epochs 12 --batch_size 2048 --robustness_file data/samples/TestFunctions_m1.java

detection-evaluate:
	$(PYTHON) scripts/detection/04_evaluate_model.py

detection-predict:
	$(PYTHON) scripts/detection/05_predict.py $(or $(FILE),data/samples/TestFunctions_m1.java)

detection-run:
	$(PYTHON) models/detection/run.py

detection-pipeline: detection-dataset detection-tokenize detection-train detection-evaluate

# Model 2: which lines of a vulnerable method?
localization-dataset:
	$(PYTHON) scripts/localization/01_build_dataset.py $(JULIET) $(PROCESSED)/localization_dataset.csv --n_total $(LOCALIZATION_TOTAL) --seed $(SEED)

localization-tokenize:
	$(PYTHON) scripts/localization/02_tokenize_dataset.py $(PROCESSED)/localization_dataset.csv --maxlen 256 --radius 2 --seed $(SEED)

localization-train:
	$(PYTHON) scripts/localization/03_grid_search.py --cell_type lstm --epochs 12 --batch_size 2048 \
		--embedding_dims 64,96 --rnn_units_grid "" --dropouts 0.2,0.3 --learning_rates 0.001

localization-evaluate:
	$(PYTHON) scripts/localization/04_evaluate_model.py

localization-predict:
	$(PYTHON) scripts/localization/05_predict.py $(or $(FILE),data/samples/TestFunctions.java)

localization-run:
	$(PYTHON) models/localization/run.py

localization-pipeline: localization-dataset localization-tokenize localization-train localization-evaluate

pipeline: detection-pipeline localization-pipeline
