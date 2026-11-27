# NFS-e Nacional

Scripts to download NFS-e Nacional documents for a date range using an ICP-Brasil A1 certificate and generate a CSV summary.

## Requirements

- Python 3.10 or newer
- An A1 certificate file (`.pfx` or `.p12`) and its password

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Run the downloader:

```powershell
python src\baixar_nfse_nacional.py
```

The script asks for a date range, whether to retrieve issued or received invoices, and the certificate path and password. Downloaded XML files and generated CSV summaries are stored under `xmls_nfse\`.

`src\teste_adn.py` is a manual API test script. It prompts for the CNPJ to use.

## Sensitive data

Invoice XML files, CSV summaries, certificates, and private keys are local data and are excluded from Git by `.gitignore`. Do not add them to the repository.
