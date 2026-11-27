import os
import re
import gzip
import locale
import base64
import getpass
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import datetime

import requests
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates

BASE_URL = "https://adn.nfse.gov.br/contribuintes/DFe"


def configurar_locale_sistema():
    """Tenta aplicar o padrão regional configurado no sistema operacional."""
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        pass


def solicitar_data(prompt: str) -> datetime:
    """Solicita e valida uma data no formato dd/mm/aa."""
    while True:
        valor = input(prompt).strip()
        try:
            return datetime.strptime(valor, "%d/%m/%y")
        except ValueError:
            print("Formato inválido. Use dd/mm/aa (ex.: 01/11/26).")


def solicitar_tipo_operacao() -> str:
    """Solicita se o download será de notas EMITIDAS pelo CNPJ ou RECEBIDAS para o CNPJ."""
    while True:
        tipo = input(
            "Baixar notas [E]mitidas pelo seu CNPJ ou [R]ecebidas para o seu CNPJ? (E/R): "
        ).strip().upper()
        if tipo in ("E", "R"):
            return tipo
        print("Opção inválida. Digite 'E' para emitidas ou 'R' para recebidas.")


def apenas_digitos(valor: str) -> str:
    return re.sub(r"\D", "", valor or "")


def extrair_cnpj_certificado(cert: x509.Certificate) -> str:
    """Extrai o CNPJ (14 dígitos) do certificado A1 ICP-Brasil."""
    oid_cnpj = x509.ObjectIdentifier("2.16.76.1.3.3")
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for other_name in san.value.get_values_for_type(x509.OtherName):
            if other_name.type_id == oid_cnpj:
                raw = other_name.value.decode("utf-8", errors="ignore")
                cnpj = apenas_digitos(raw)
                if len(cnpj) >= 14:
                    return cnpj[-14:]
    except x509.ExtensionNotFound:
        pass

    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    for attr in cns:
        limpo = attr.value.replace(".", "").replace("/", "").replace("-", "")
        matches = re.findall(r"\d{14}", limpo)
        if matches:
            return matches[-1]

    subject_str = cert.subject.rfc4514_string()
    for grupo in re.findall(r"\d+", subject_str):
        if len(grupo) == 14:
            return grupo

    raise ValueError("Não foi possível identificar um CNPJ de 14 dígitos no certificado A1.")


def carregar_certificado_pfx(pfx_path: str, senha: str):
    """Carrega certificado A1 (.pfx/.p12), extrai CNPJ e cria arquivos temporários PEM."""
    with open(pfx_path, "rb") as f:
        pfx_data = f.read()

    private_key, cert, additional_certs = load_key_and_certificates(
        pfx_data, senha.encode("utf-8") if senha else None
    )

    if private_key is None or cert is None:
        raise ValueError("Não foi possível extrair chave privada e certificado do arquivo .pfx.")

    cnpj_cert = extrair_cnpj_certificado(cert)

    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    chain_pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (additional_certs or []))

    key_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
    cert_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")

    key_file.write(key_pem)
    key_file.close()

    cert_file.write(cert_pem + chain_pem)
    cert_file.close()

    return cert_file.name, key_file.name, cnpj_cert


def limpar_xmls_anteriores(pasta_xmls: str) -> int:
    """Exclui todos os arquivos .xml existentes na pasta informada antes do novo download."""
    removidos = 0
    if not os.path.isdir(pasta_xmls):
        return removidos

    for nome in os.listdir(pasta_xmls):
        if nome.lower().endswith(".xml"):
            caminho = os.path.join(pasta_xmls, nome)
            if os.path.isfile(caminho):
                os.remove(caminho)
                removidos += 1

    return removidos


def decodificar_xml_dfe(conteudo: str) -> str:
    """Decodifica ArquivoXml (Base64 + GZip quando aplicável) para string XML."""
    if not conteudo:
        return ""

    texto = conteudo.strip()
    if texto.startswith("<"):
        return texto

    try:
        raw_bytes = base64.b64decode(texto, validate=False)
        if raw_bytes[:2] == b"\x1f\x8b":
            xml_bytes = gzip.decompress(raw_bytes)
        else:
            xml_bytes = raw_bytes
        return xml_bytes.decode("utf-8", errors="replace")
    except Exception:
        return texto


def parsear_data_iso(valor: str) -> datetime | None:
    """Converte string ISO/data do XML para datetime."""
    if not valor:
        return None
    txt = valor.strip()[:19]
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(txt, fmt)
        except ValueError:
            continue
    return None


def extrair_data_xml(root: ET.Element, fallback_str: str = "") -> datetime | None:
    """Tenta extrair data de emissão/processamento do XML ou do campo JSON."""
    for tag_alvo in ("dhemi", "dhproc", "dcompet"):
        for elem in root.iter():
            if elem.tag.split("}")[-1].lower() == tag_alvo and elem.text:
                dt = parsear_data_iso(elem.text)
                if dt:
                    return dt

    return parsear_data_iso(fallback_str)


def formatar_data_hora_sistema(dh_emi_str: str) -> tuple[str, str]:
    """Separa e formata dhEmi em (Data, Hora) no padrão do sistema."""
    dt = parsear_data_iso(dh_emi_str)
    if not dt:
        return "", ""

    try:
        data_fmt = dt.strftime("%x")
    except Exception:
        data_fmt = dt.strftime("%d/%m/%Y")

    try:
        hora_fmt = dt.strftime("%X")
    except Exception:
        hora_fmt = dt.strftime("%H:%M:%S")

    return data_fmt, hora_fmt


def formatar_valor_virgula(valor_str: str) -> str:
    """Converte separador decimal de ponto para vírgula."""
    texto = (valor_str or "").strip()
    if not texto:
        return ""
    try:
        num = float(texto.replace(",", "."))
        return f"{num:.2f}".replace(".", ",")
    except ValueError:
        return texto.replace(".", ",")


def colocar_entre_aspas(valor: str) -> str:
    """Envolve o texto entre aspas duplas, escapando aspas internas se existirem."""
    limpo = (valor or "").replace('"', '""')
    return f'"{limpo}"'


def xml_corresponde_ao_tipo(root: ET.Element, cnpj_alvo: str, tipo_operacao: str) -> bool:
    """
    Verifica no XML se o CNPJ do certificado está no bloco de emitente/prestador ('E')
    ou no bloco de tomador/destinatário ('R').
    """
    tags_emitente = {"emit", "prest", "emitente", "prestador"}
    tags_recebedor = {"dest", "toma", "tomador", "destinatario"}

    cnpjs_emitentes = set()
    cnpjs_recebedores = set()

    for elem in root.iter():
        tag_local = elem.tag.split("}")[-1].lower()

        if tag_local in tags_emitente:
            for sub in elem.iter():
                if sub.tag.split("}")[-1].lower() == "cnpj" and sub.text:
                    cnpjs_emitentes.add(apenas_digitos(sub.text))

        elif tag_local in tags_recebedor:
            for sub in elem.iter():
                if sub.tag.split("}")[-1].lower() == "cnpj" and sub.text:
                    cnpjs_recebedores.add(apenas_digitos(sub.text))

    if tipo_operacao == "E":
        return cnpj_alvo in cnpjs_emitentes
    elif tipo_operacao == "R":
        return cnpj_alvo in cnpjs_recebedores

    return False


def sanitizar_nome_arquivo(nome: str) -> str:
    return re.sub(r'[\\/*?:"<>|]', "_", nome)


def consultar_nsu_com_retry(session: requests.Session, nsu: int, cnpj_consulta: str, tentativas: int = 3):
    url = f"{BASE_URL}/{nsu}"
    for tentativa in range(1, tentativas + 1):
        try:
            return session.get(
                url,
                params={"cnpjConsulta": cnpj_consulta},
                headers={"Accept": "application/json"},
                timeout=30,
            )
        except requests.RequestException:
            if tentativa == tentativas:
                raise
            time.sleep(1.5 * tentativa)


def buscar_texto_tag(elemento: ET.Element | None, nome_tag_local: str) -> str:
    """Busca recursivamente o primeiro elemento com o nome de tag (ignorando namespace) e retorna seu texto."""
    if elemento is None:
        return ""
    alvo = nome_tag_local.lower()
    for elem in elemento.iter():
        if elem.tag.split("}")[-1].lower() == alvo and elem.text:
            return elem.text.strip()
    return ""


def buscar_elemento(elemento: ET.Element | None, nome_tag_local: str) -> ET.Element | None:
    """Retorna o primeiro subelemento com o nome de tag especificado (ignorando namespace)."""
    if elemento is None:
        return None
    alvo = nome_tag_local.lower()
    for elem in elemento.iter():
        if elem.tag.split("}")[-1].lower() == alvo:
            return elem
    return None


def extrair_dados_nfse_xml(caminho_xml: str) -> dict | None:
    """Abre um arquivo XML de NFS-e e extrai os campos solicitados para o CSV."""
    try:
        tree = ET.parse(caminho_xml)
        root = tree.getroot()
    except ET.ParseError as exc:
        print(f"[AVISO] Falha ao ler XML '{caminho_xml}': {exc}")
        return None

    inf_nfse = buscar_elemento(root, "infNFSe")
    inf_dps = buscar_elemento(root, "infDPS")
    toma = buscar_elemento(inf_dps, "toma") if inf_dps is not None else buscar_elemento(root, "toma")

    id_nfse = ""
    if inf_nfse is not None:
        attr_id = inf_nfse.attrib.get("Id", "").strip()
        id_nfse = attr_id[3:] if attr_id.upper().startswith("NFS") else attr_id

    if not id_nfse:
        id_nfse = os.path.splitext(os.path.basename(caminho_xml))[0]

    id_dps = inf_dps.attrib.get("Id", "").strip() if inf_dps is not None else ""
    serie_dps = buscar_texto_tag(inf_dps, "serie")
    n_dps = buscar_texto_tag(inf_dps, "nDPS")
    n_nfse = buscar_texto_tag(inf_nfse, "nNFSe")
    n_dfse = buscar_texto_tag(inf_nfse, "nDFSe")
    c_stat = buscar_texto_tag(inf_nfse, "cStat")
    dh_emi_bruto = buscar_texto_tag(inf_dps, "dhEmi") or buscar_texto_tag(root, "dhEmi")
    data_fmt, hora_fmt = formatar_data_hora_sistema(dh_emi_bruto)

    cnpj_tomador = buscar_texto_tag(toma, "CNPJ") or buscar_texto_tag(toma, "CPF")
    x_nome_tomador = buscar_texto_tag(toma, "xNome")
    v_serv_bruto = buscar_texto_tag(inf_dps, "vServ") or buscar_texto_tag(root, "vServ")
    v_serv_fmt = formatar_valor_virgula(v_serv_bruto)

    return {
        "Id": id_nfse,
        "Id_DPS": id_dps,
        "serie_DPS": serie_dps,
        "nDPS": n_dps,
        "nNFSe": n_nfse,
        "nDFSe": n_dfse,
        "cStat": c_stat,
        "Data": data_fmt,
        "Hora": hora_fmt,
        "CNPJ_Tomador": cnpj_tomador,
        "xNome": x_nome_tomador,
        "vServ": v_serv_fmt,
    }


def gerar_csv_dos_xmls(pasta_xmls: str, caminho_csv: str) -> int:
    """Lê todos os arquivos .xml da pasta indicada e grava o resumo em CSV sem barras de escape."""
    arquivos_xml = sorted(
        os.path.join(pasta_xmls, nome)
        for nome in os.listdir(pasta_xmls)
        if nome.lower().endswith(".xml")
    )

    cabecalho = "Id;nNFSe;nDFSe;cStat;Data;Hora;CNPJ_Tomador;xNome;vServ;Id_DPS;serie_DPS;nDPS"
    linhas = [cabecalho]

    for arq in arquivos_xml:
        dados = extrair_dados_nfse_xml(arq)
        if not dados:
            continue

        id_aspas = colocar_entre_aspas(dados["Id"])
        id_dps_aspas = colocar_entre_aspas(dados["Id_DPS"])
        cnpj_aspas = colocar_entre_aspas(dados["CNPJ_Tomador"])
        nome_aspas = colocar_entre_aspas(dados["xNome"])

        linha = ";".join([
            id_aspas,
            dados["nNFSe"],
            dados["nDFSe"],
            dados["cStat"],
            dados["Data"],
            dados["Hora"],
            cnpj_aspas,
            nome_aspas,
            dados["vServ"],
            id_dps_aspas,
            dados["serie_DPS"],
            dados["nDPS"],
        ])
        linhas.append(linha)

    with open(caminho_csv, mode="w", newline="", encoding="utf-8-sig") as f_csv:
        f_csv.write("\n".join(linhas) + "\n")

    return len(linhas) - 1


def baixar_nfses_por_periodo(
    cert_path: str,
    key_path: str,
    cnpj_cert: str,
    data_ini: datetime,
    data_fim: datetime,
    tipo_operacao: str,
    pasta_base: str = "xmls_nfse",
) -> str:
    subpasta = "emitidas" if tipo_operacao == "E" else "recebidas"
    pasta_saida = os.path.join(pasta_base, subpasta)
    os.makedirs(pasta_saida, exist_ok=True)

    removidos = limpar_xmls_anteriores(pasta_saida)
    print(f"\nXMLs anteriores removidos em '{pasta_saida}': {removidos}")

    dt_inicio = data_ini.replace(hour=0, minute=0, second=0)
    dt_fim = data_fim.replace(hour=23, minute=59, second=59)

    descricao_tipo = "EMITIDAS pelo CNPJ" if tipo_operacao == "E" else "RECEBIDAS para o CNPJ"

    session = requests.Session()
    session.cert = (cert_path, key_path)

    nsu_atual = 0
    total_baixados = 0
    lotes_vazios_seguidos = 0

    print(
        f"Buscando NFS-e {descricao_tipo} {cnpj_cert} "
        f"de {dt_inicio:%d/%m/%Y} até {dt_fim:%d/%m/%Y}...\n"
    )

    while True:
        try:
            resp = consultar_nsu_com_retry(session, nsu_atual, cnpj_cert)
        except requests.RequestException as e:
            print(f"Erro de conexão persistente no NSU {nsu_atual}: {e}")
            break

        if resp.status_code == 404:
            print("Fim da consulta (HTTP 404 - sem mais documentos na fila).")
            break

        if resp.status_code != 200:
            print(f"NSU {nsu_atual} -> HTTP {resp.status_code}: {resp.text[:250]}")
            break

        payload = resp.json()
        documentos = payload.get("LoteDFe") or []

        if not documentos:
            lotes_vazios_seguidos += 1
            if lotes_vazios_seguidos >= 2:
                print("Nenhum documento adicional retornado. Encerrando varredura.")
                break
            nsu_atual += 1
            continue

        lotes_vazios_seguidos = 0
        maior_nsu_lote = nsu_atual

        for doc in documentos:
            doc_nsu = doc.get("NSU")
            if doc_nsu is not None:
                try:
                    maior_nsu_lote = max(maior_nsu_lote, int(doc_nsu))
                except (ValueError, TypeError):
                    pass

            if (doc.get("TipoDocumento") or "").upper() != "NFSE":
                continue

            xml_bruto = doc.get("ArquivoXml") or doc.get("xml") or ""
            xml_texto = decodificar_xml_dfe(xml_bruto)
            if not xml_texto:
                continue

            try:
                root = ET.fromstring(xml_texto)
            except ET.ParseError:
                print(f"[AVISO] XML inválido no NSU {doc_nsu}, ignorado.")
                continue

            data_str_json = (
                doc.get("DataHoraGeracao")
                or doc.get("dhEmi")
                or doc.get("dataEmissao")
                or ""
            )
            data_doc = extrair_data_xml(root, data_str_json)

            if data_doc and not (dt_inicio <= data_doc <= dt_fim):
                continue

            if not xml_corresponde_ao_tipo(root, cnpj_cert, tipo_operacao):
                continue

            chave = (
                doc.get("ChaveAcesso")
                or doc.get("chaveAcesso")
                or f"nsu_{doc_nsu or total_baixados + 1}"
            )
            nome_arquivo = sanitizar_nome_arquivo(f"{chave}.xml")
            caminho_xml = os.path.join(pasta_saida, nome_arquivo)

            with open(caminho_xml, "w", encoding="utf-8") as f_xml:
                f_xml.write(xml_texto)

            total_baixados += 1
            data_fmt = f"{data_doc:%d/%m/%Y %H:%M}" if data_doc else ""
            print(f"[OK] NSU {doc_nsu} | {data_fmt} -> {caminho_xml}")

        nsu_atual = maior_nsu_lote + 1

    print(f"\nConcluído. Total de XMLs ({subpasta}) salvos nesta execução: {total_baixados}")
    return pasta_saida


def main():
    configurar_locale_sistema()
    print("=== Download de XMLs e Geração de CSV - NFS-e Nacional (Certificado A1) ===")
    data_ini = solicitar_data("Data inicial (dd/mm/aa): ")
    data_fim = solicitar_data("Data final   (dd/mm/aa): ")

    if data_fim < data_ini:
        print("Erro: a data final não pode ser anterior à data inicial.")
        input("\nPressione ENTER para sair...")
        return

    tipo_operacao = solicitar_tipo_operacao()

    pfx_path = input("Caminho do certificado A1 (.pfx/.p12): ").strip().strip('"')
    if not os.path.isfile(pfx_path):
        print(f"Arquivo não encontrado: {pfx_path}")
        input("\nPressione ENTER para sair...")
        return

    senha = getpass.getpass("Senha do certificado A1: ")

    cert_pem_path = None
    key_pem_path = None
    try:
        cert_pem_path, key_pem_path, cnpj_cert = carregar_certificado_pfx(pfx_path, senha)
        print(f"CNPJ identificado no certificado: {cnpj_cert}")
        pasta_saida = baixar_nfses_por_periodo(
            cert_pem_path,
            key_pem_path,
            cnpj_cert,
            data_ini,
            data_fim,
            tipo_operacao,
        )

        subpasta = "emitidas" if tipo_operacao == "E" else "recebidas"
        caminho_csv = os.path.join("xmls_nfse", f"resumo_nfse_{subpasta}.csv")
        total_csv = gerar_csv_dos_xmls(pasta_saida, caminho_csv)
        print(f"CSV gerado com sucesso ({total_csv} registro(s)): {caminho_csv}")

    except Exception as e:
        print(f"Erro ao processar certificado, baixar notas ou gerar CSV: {e}")
    finally:
        for p in (cert_pem_path, key_pem_path):
            if p and os.path.exists(p):
                os.remove(p)
        input("\nPressione ENTER para sair...")

if __name__ == "__main__":
    main()

    