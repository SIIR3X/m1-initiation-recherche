build_dataset:
	python3 scripts/001_build_dataset.py ./data/raw/juliet/Java/src/testcases/CWE89_SQL_Injection/ ./data/processed/dataset.csv --augment 20

tokenize:
	python3 scripts/002_tokenize_dataset.py ./data/processed/dataset.csv --maxlen 122

build_model:
	python3 scripts/003_build_model.py

train_model:
	python3 scripts/004_train_model.py --epochs 50 --batch_size 32

grid_search:
	python3 scripts/005_grid_search.py

evaluate_model:
	python3 scripts/006_evaluate_model.py

predict:
	python3 scripts/007_predict.py src/TestCase.java
