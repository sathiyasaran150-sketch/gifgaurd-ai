# GIFGuard AI - Dataset Starter

## What this creates
- `data/benign/`: downloaded GIF files that pass basic GIF signature and Pillow checks.
- `data/suspicious/`: copies of those GIFs with a harmless educational marker appended after the file.
- `gif_dataset.csv`: file-structure features and labels (`0 = benign`, `1 = synthetic suspicious`).

**Important:** the suspicious class is synthetically generated for an academic prototype. These files are not real malware and the model must not be described as detecting all GIF malware.

## Run on Windows
1. Install Python 3.10+.
2. Extract this ZIP.
3. Open Command Prompt in the extracted `GIFGuard_AI_Dataset_Starter` folder.
4. Run:

```bash
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
py build_dataset.py
```

The script starts with 100 benign GIFs and creates one synthetic suspicious variant per benign GIF (up to 200 CSV rows). Increase `MAX_BENIGN` near the top of `build_dataset.py` only after the first run works.

## Dataset source and licence notes
The downloader reads the Google Research Web Images `images.csv` metadata and selects rows marked GIF. The repository states that each image has its own licence, copyright and credits in that CSV; check those details before redistributing any downloaded image:
https://github.com/google-research-datasets/web-images

The TGIF dataset is another possible source of animated GIFs, but its Hugging Face dataset card says it is for approved non-commercial research purposes and provides GIF URLs. Review its terms before using it:
https://huggingface.co/datasets/HuggingFaceM4/TGIF

## Method limitations
- The `trailing_data_bytes` feature uses a simple last-semicolon heuristic for the GIF trailer; it is a baseline feature, not a complete GIF parser.
- This starter only synthesizes trailing-data anomalies. It does not create executable payloads, real malware, or dangerous files.
- Keep variants from the same original GIF together when making train/test splits. Do not randomly split rows, because that can cause data leakage.
