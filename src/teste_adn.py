import os
import json
import getpass
import tempfile
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates

BASE_URL = "https://adn.nfse.gov.br/contribuintes/DFe"


def extrair_pem(pfx_path: str, senha: str):
    with open(pfx_path, "rb") as f:
        private_key, cert, chain = load_key_and_certificates(
            f.read(), senha.encode("utf-8") if senha else None
        )

    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    chain_pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (chain or []))

    kf = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
    cf = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
    kf.write(key_pem)
    kf.close()
    cf.write(cert_pem + chain_pem)
    cf.close()
    return cf.name, kf.name


def main():
    pfx_path = input("Caminho do .pfx: ").strip().strip('"')
    senha = getpass.getpass("Senha do .pfx: ")

    cert_path = key_path = None
    try:
        cert_path, key_path = extrair_pem(pfx_path, senha)

        for url in [f"{BASE_URL}/0", f"{BASE_URL}/126525"]:
            print(f"\n--- Testando GET {url} ---")
            try:
                r = requests.get(
                    url,
                    cert=(cert_path, key_path),
                    headers={"Accept": "application/json"},
                    timeout=20,
                )
                print("HTTP Status:", r.status_code)
                try:
                    data = r.json()
                    print(json.dumps(data, ensure_ascii=False, indent=2))
                except ValueError:
                    print("Resposta texto:", r.text[:1000])
            except requests.RequestException as exc:
                print("Erro de requisição:", exc)

        print("\n--- Testando faixa de NSUs ---")
        cnpj_alvo = input("CNPJ para consulta (somente números): ").strip()
        print("\n--- Testando faixa de NSUs com cnpjConsulta ---")
        for nsu_teste in [0, 1, 2, 5, 10, 50, 100]:
            url = f"{BASE_URL}/{nsu_teste}"
            try:
                r = requests.get(
                    url,
                    params={"cnpjConsulta": cnpj_alvo},
                    cert=(cert_path, key_path),
                    headers={"Accept": "application/json"},
                    timeout=20,
                )
                print(f"NSU {nsu_teste} -> HTTP {r.status_code} | {r.text[:400]}")
            except requests.RequestException as exc:
                print(f"NSU {nsu_teste} -> Erro de requisição: {exc}")
    finally:
        for p in (cert_path, key_path):
            if p and os.path.exists(p):
                os.remove(p)

if __name__ == "__main__":
    main()