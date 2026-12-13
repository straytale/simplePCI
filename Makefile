# simplePCI Makefile
# 本專案為 Python，無 C 編譯步驟；C 專案共用旗標 -Wall -Wextra -std=c11 不適用於此處，
# 改以 py_compile 做語法檢查、unittest 跑單元測試。

PYTHON ?= python3

.PHONY: all test lint clean help

all: lint test

test:
	$(PYTHON) -m unittest -v test_simplePCI

lint:
	$(PYTHON) -m py_compile simplePCI.py test_simplePCI.py

clean:
	rm -rf __pycache__ *.pyc

help:
	@echo "make test  - run unit tests (no hardware required)"
	@echo "make lint  - syntax-check Python sources"
	@echo "make clean - remove Python caches"
