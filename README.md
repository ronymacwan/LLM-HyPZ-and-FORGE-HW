# LLM-HyPZ and FORGE-HW

This repository contains code and pipelines for experiments using the LLM-HyPZ and FORGE-HW frameworks.

Authors: Rony Macwan, Zhaoming Wang  
Affiliation: University of Arizona

## Overview

This repository has code for scraping CWE data, preprocessing, reproducing experiments, and running an end-to-end pipeline for experiments with LLM-HyPZ and FORGE-HW. 

---

## File structure

- crawler/
  - cwe_scraper.py
  - data_cleaned.csv
  - preprocessing.ipynb
- genie_repro/
  - data/ (folder)
  - outputs/ (folder)
  - scripts/ (folder)
  - src/ (folder)
- pipeline-main/
  - run_pipeline.py
  - data/ (folder)
  - methods/ (folder)
  - output/ (folder)
  - retrieval/ (folder)
  - test/ (folder)
  - utils/ (folder)

---

## Detailed descriptions

### crawler/
- `cwe_scraper.py`  
  A Python script for scraping CWE (Common Weakness Enumeration) or other vulnerability documentation and exporting structured data. Typical functionality:
  - Fetch CWE pages or indices
  - Parse HTML (e.g., using BeautifulSoup) to extract CWE ID, title, description, examples, references, categories
  - Clean and normalize text (strip tags, fix encodings)
  - Save results to CSV (e.g., `crawler/data_cleaned.csv`)

- `preprocessing.ipynb`  
  Jupyter notebook for preprocessing of the scraped dataset.

- `data_cleaned.csv`  
  Cleaned dataset produced by the scraping and preprocessing steps.

### pipeline-main/
- `run_pipeline.py`  
  Top-level runner/orchestrator for experiments and the main pipeline. Typical responsibilities:
  - Parse configuration and CLI flags
  - Run pipeline stages: ingestion, preprocessing, indexing/retrieval setup, method execution/model inference, evaluation and result export
  - Provide logging, checkpointing, and error handling
  - Allow running end-to-end or specific stages

- `data/`  
  Datasets or dataset manifests consumed by the pipeline.

- `methods/`  
  Implementations of models, evaluation routines, and experiment variants.

- `retrieval/`  
  Index building, embedding code, vector store interfaces, and search wrappers.

- `output/`  
  Predictions, metrics, logs, and artifacts produced by the pipeline.

- `utils/`  
  Utility functions used across the pipeline (I/O helpers, normalization, config readers).

- `test/`  
  Unit and integration tests for pipeline components.

### genie_repro/
A directory intended for reproducing experiments.

- `data/` — datasets used for reproduction runs.
- `outputs/` — experiment outputs and logs for reproducibility.
- `scripts/` — convenience scripts to launch experiments (training/eval wrappers, preprocessing).
- `src/` — source code implementing models, training loops, metrics, and data loaders.
