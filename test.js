// sendNfse.js
const fs = require('fs');
const zlib = require('zlib');
const axios = require('axios');
const https = require('https');
const forge = require('node-forge');

const { SignedXml } = require('xml-crypto');
const { DOMParser, XMLSerializer } = require('xmldom');

// Caminho do certificado PFX
const CERT_PFX_PATH = 'certificado/00603985319a1pfx.pfx';
const CERT_PFX_PASSWORD = '';// Se houver senha, coloque aqui

// URL da API SEFIN
const URL = 'https://sefin.nfse.gov.br/sefinnacional/dps/100';

// 1) XML da NFS-e (exemplo simples)
const xmlNota = `
<Nota xmlns="http://www.sefin.fazenda.gov.br">
  <Identificacao>
    <Numero>123456</Numero>
    <Serie>1</Serie>
    <Tipo>1</Tipo>
  </Identificacao>
  <!-- outros campos aqui -->
</Nota>
`;

// Função utilitária para remover cabeçalho/rodapé do certificado e newlines
function pemToBase64(certPem) {
  return certPem
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\r?\n|\r/g, '');
}

// 2) Assinar o XML (XMLDSIG enveloped, SHA256)
function assinarXml(xmlStr, certPem, keyPem) {
  // Parseia o XML
  const doc = new DOMParser().parseFromString(xmlStr, 'application/xml');

  // Cria SignedXml
  const sig = new SignedXml();

  // Forçar algoritmos SHA256
  sig.signatureAlgorithm = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
  sig.addReference(
    "//*[local-name(.)='Nota']", // referenciar o elemento Nota (marca enveloped)
    ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'],
    'http://www.w3.org/2001/04/xmlenc#sha256' // digestAlgorithm
  );

  // Injetar KeyInfo com X509Certificate (sem headers/footers)
  const certB64 = pemToBase64(certPem);
  sig.keyInfoProvider = {
    getKeyInfo() {
      return `<X509Data><X509Certificate>${certB64}</X509Certificate></X509Data>`;
    },
    // getKey é usado internamente para assinar (retorna private key)
    getKey() {
      return keyPem;
    }
  };

  // Indica a chave privada para assinatura
  sig.signingKey = keyPem;

  // Serializa o XML atual para string antes de computar assinatura
  const xmlSerialized = new XMLSerializer().serializeToString(doc);
  sig.computeSignature(xmlSerialized, {
    // onde inserir a assinatura: aqui após o elemento Nota
    location: { reference: "//*[local-name(.)='Nota']", action: 'append' }
  });

  const signedXml = sig.getSignedXml();
  return Buffer.from(signedXml, 'utf8');
}

// 3) Comprimir com GZIP e codificar em Base64
function compactarECodificar(xmlAssinadoBuffer) {
  const gz = zlib.gzipSync(xmlAssinadoBuffer);
  return gz.toString('base64');
}

// 4) Criar JSON para envio
function criarJsonEnvio(xmlB64) {
  return {
    documento: xmlB64,
    tipoDocumento: "XML",
    codificacao: "GZIP_BASE64",
    assinatura: "XMLDSIG"
  };
}

// 5) Enviar requisição com certificado cliente
async function enviarRequisicao(jsonData, pfxPath, pfxPass) {
  const pfx = fs.readFileSync(pfxPath);

  const httpsAgent = new https.Agent({
    pfx,
    passphrase: pfxPass,
    rejectUnauthorized: true
  });

  try {
    const resp = await axios.post(URL, jsonData, {
      httpsAgent,
      headers: {
        'Content-Type': 'application/json'
      },
      timeout: 30000
    });

    console.log('Status:', resp.status);
    console.log('Resposta:', resp.data);
  } catch (err) {
    if (err.response) {
      console.error('Erro na resposta:', err.response.status, err.response.data);
    } else {
      console.error('Erro na requisição:', err.message);
    }
  }
}

// Função para extrair certPem e keyPem do .pfx
function extrairCertEKeyDoPfx(pfxPath, pfxPass) {
  const pfxData = fs.readFileSync(pfxPath);
  const p12Asn1 = forge.asn1.fromDer(pfxData.toString('binary'));
  const p12 = forge.pkcs12.pkcs12FromAsn1(p12Asn1, pfxPass);

  let certPem = '';
  let keyPem = '';

  for (const safeContent of p12.safeContents) {
    for (const safeBag of safeContent.safeBags) {
      if (safeBag.cert) {
        certPem = forge.pki.certificateToPem(safeBag.cert);
      }
      if (safeBag.key) {
        keyPem = forge.pki.privateKeyToPem(safeBag.key);
      }
    }
  }
  return { certPem, keyPem };
}

// --- Execução das etapas ---
(async () => {
  try {
    // Extrair certPem e keyPem do .pfx
    const { certPem, keyPem } = extrairCertEKeyDoPfx(CERT_PFX_PATH, CERT_PFX_PASSWORD);
    const xmlAssinadoBuf = assinarXml(xmlNota, certPem, keyPem);
    const xmlB64 = compactarECodificar(xmlAssinadoBuf);
    const jsonEnvio = criarJsonEnvio(xmlB64);

    console.log('JSON pronto para envio (campo documento em Base64, ocultado na impressão).');
    // opcional: console.log(JSON.stringify(jsonEnvio, null, 2));

    await enviarRequisicao(jsonEnvio, CERT_PFX_PATH, CERT_PFX_PASSWORD);
  } catch (e) {
    console.error('Erro geral:', e);
  }
})();
