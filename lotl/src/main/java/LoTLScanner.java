import javax.xml.parsers.*;
import javax.xml.xpath.*;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.util.ASN1Dump;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.qualified.QCStatement;
import org.w3c.dom.NodeList;

import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.QcStatementUtils;

import java.io.*;
import java.net.URI;
import java.nio.file.*;
import java.security.cert.*;
import java.util.*;
import jakarta.json.*;

public class LoTLScanner {

    /* --------- CONFIGURATION --------- */
    private static final String LOTL_URL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";
    private static final Path CACHE_DIR = Paths.get("tl-cache");
    private static final Path OUTPUT = Paths.get("certificates.json");
    /* --------------------------------- */

    private static final Map<ASN1ObjectIdentifier, String> friendly = Map.of(
            QCStatement.id_etsi_qcs_QcCompliance, "QcCompliance",
            QCStatement.id_etsi_qcs_QcSSCD, "QcSSCD",
            QCStatement.id_etsi_qcs_LimiteValue, "QcLimitValue",
            QCStatement.id_etsi_qcs_RetentionPeriod, "QcRetentionPeriod",
            QCStatement.id_etsi_qcs_QcPds, "QcPDS",
            QCStatement.id_etsi_qcs_QcType, "QcType");

    public static void main(String[] args) throws Exception {

        String certString = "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";

        // byte[] decoded = Base64.getDecoder().decode(certString);
        // CertificateFactory cf = CertificateFactory.getInstance("X.509");
        // X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(decoded));

        // byte[] ext = cert.getExtensionValue(Extension.qCStatements.getId());

        // // unwrap outer OCTET STRING
        // ASN1Sequence seq = (ASN1Sequence) ASN1Sequence
        //         .fromByteArray(org.bouncycastle.asn1.DEROctetString.getInstance(ext).getOctets());
        // System.out.println(ASN1Dump.dumpAsString(seq, true));

        var token = DSSUtils.loadCertificateFromBase64EncodedString(certString);
        var qcstatements = QcStatementUtils.getQcStatements(token);

        // System.out.println(qcstatements.getOid());
        // System.out.println(qcstatements.getDescription());
        // qcstatements.getQcEuPDS().forEach(pdsLocation -> 
        //     System.out.println(pdsLocation.getUrl() + " (" + pdsLocation.getLanguage() + ")"));
        // System.out.println(qcstatements.getQcLimitValue().getAmount() + " " +
        //     qcstatements.getQcLimitValue().getCurrency() + " (exponent: " +
        //     qcstatements.getQcLimitValue().getExponent() + ")");
        // System.out.println(qcstatements.getQcEuRetentionPeriod());
        // System.out.println(qcstatements.getQcLegislationCountryCodes());
        // System.out.println(qcstatements.getQcSemanticsIdentifier());
        // System.out.println(qcstatements.getQcTypes());
        // System.out.println("isQcCompliance: " + qcstatements.isQcCompliance());
        // System.out.println("isQcQSCD: " + qcstatements.isQcQSCD());

        scanX509Certificates();
    }

    public static void scanX509Certificates() throws Exception {
        disableSSLChecks(); // some TLs use self-signed certs

        Files.createDirectories(CACHE_DIR);

        /* 1. Download LoTL and all TLs referenced in it */
        List<Path> localFiles = downloadAll();

        /* 2. Parse local XML files and collect certificates */
        try (JsonWriter jw = Json.createWriter(
                Files.newBufferedWriter(OUTPUT, StandardOpenOption.CREATE,
                        StandardOpenOption.TRUNCATE_EXISTING))) {

            JsonArrayBuilder root = Json.createArrayBuilder();
            for (Path p : localFiles) {
                System.out.println(ts() + " Parsing " + p.getFileName());
                JsonArrayBuilder certs = Json.createArrayBuilder();
                for (CertificateInfo ci : parseXmlFile(p)) {
                    JsonArrayBuilder qcArr = Json.createArrayBuilder();
                    for (Map<String, Object> s : ci.qcStatements) {
                        JsonObjectBuilder o = Json.createObjectBuilder()
                                .add("oid", (String) s.get("oid"));
                        if (s.containsKey("info"))
                            o.add("info", s.get("info").toString());
                        qcArr.add(o);
                    }

                    certs.add(Json.createObjectBuilder()
                            .add("subject", ci.subject)
                            .add("issuer", ci.issuer)
                            .add("serial", ci.serialNumber)
                            .add("notBefore", ci.validFrom)
                            .add("notAfter", ci.validTo)
                            .add("qcStatements", qcArr));
                    // add to your JSON array
                }

                root.add(Json.createObjectBuilder()
                        .add("source", p.getFileName().toString())
                        .add("certificates", certs));
            }

            jw.write(root.build());
        }
        System.out.println(ts() + " Finished. Results in " + OUTPUT.toAbsolutePath());
    }

    /* ------------------------------------------------------------------ */
    /* 1. DOWNLOAD PHASE */
    /* ------------------------------------------------------------------ */
    private static List<Path> downloadAll() throws Exception {
        List<Path> result = new ArrayList<>();

        /* Always fetch the LoTL itself */
        Path lotlLocal = download(LOTL_URL);
        result.add(lotlLocal);

        /* Parse LoTL for TL locations */
        DocumentBuilder db = DocumentBuilderFactory.newInstance()
                .newDocumentBuilder();
        org.w3c.dom.Document doc = db.parse(lotlLocal.toFile());

        XPath xp = XPathFactory.newInstance().newXPath();
        javax.xml.xpath.XPathExpression exp = xp.compile(
                "//TrustServiceStatusList/SchemeInformation/PointersToOtherTSL/OtherTSLPointer/TSLLocation/text()");

        NodeList nl = (NodeList) exp.evaluate(doc, javax.xml.xpath.XPathConstants.NODESET);
        for (int i = 0; i < nl.getLength(); i++) {
            String url = nl.item(i).getTextContent().trim();
            if (url.endsWith("pdf"))
                continue; // skip PDF links
            System.out.println(ts() + " Found TL: " + url);
            try {
                Path filePath = download(url);
                result.add(filePath);
            } catch (IOException ex) {
                System.err.println(ts() + "Failed to download " + url + ": " + ex.getMessage());
            }
        }
        return result;
    }

    private static Path download(String url) throws IOException {
        String fileName = url.replaceAll("[:|\\/]", "_");
        Path filePath = CACHE_DIR.resolve(fileName);
        System.out.println(ts() + " File Path " + filePath);
        if (Files.exists(filePath)) {
            System.out.println(ts() + " Re-using cached " + filePath.getFileName());
            return filePath;
        }

        System.out.println(ts() + " Downloading " + url);
        long start = System.nanoTime();
        long totalBytes = 0;

        java.net.URLConnection conn = URI.create(url).toURL().openConnection();
        // ---- TIMEOUTS ----
        int connectTimeoutMs = 60_000; // 30 s
        int readTimeoutMs = 120_000; // 120 s
        conn.setConnectTimeout(connectTimeoutMs);
        conn.setReadTimeout(readTimeoutMs);
        // -------------------

        try (InputStream in = conn.getInputStream();
                OutputStream out = Files.newOutputStream(filePath,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.TRUNCATE_EXISTING)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                totalBytes += read;
            }
        }

        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        double speed = elapsedMs == 0 ? 0 : totalBytes * 1000.0 / elapsedMs;

        System.out.printf("%,d Bytes in %,d ms (%,.0f bytes/sec)%n",
                totalBytes, elapsedMs, speed);

        return filePath;
    }

    /* ------------------------------------------------------------------ */
    /* 2. PARSING PHASE */
    /* ------------------------------------------------------------------ */
    private static List<CertificateInfo> parseXmlFile(Path xml) throws Exception {
        List<CertificateInfo> list = new ArrayList<>();
        DocumentBuilder db = DocumentBuilderFactory.newInstance()
                .newDocumentBuilder();
        org.w3c.dom.Document doc = db.parse(xml.toFile());

        XPath xp = XPathFactory.newInstance().newXPath();
        NodeList nl = (NodeList) xp.evaluate("//X509Certificate",
                doc, javax.xml.xpath.XPathConstants.NODESET);

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        for (int i = 0; i < nl.getLength(); i++) {
            String base64 = nl.item(i).getTextContent().replaceAll("\\s", "");
            if (base64.isEmpty())
                continue;
            try {
                byte[] bytes = Base64.getDecoder().decode(base64);
                X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(bytes));
                list.add(new CertificateInfo(cert));
            } catch (Exception ex) {
                System.err.println("Skipping bad cert in " + xml.getFileName() + ": " + ex.getMessage());
            }
        }
        return list;
    }

    /* ------------------------------------------------------------------ */
    /* Helper value object */
    /* ------------------------------------------------------------------ */
    private static final class CertificateInfo {
        final String subject;
        final String issuer;
        final String serialNumber;
        final String validFrom;
        final String validTo;
        final List<Map<String, Object>> qcStatements;

        CertificateInfo(X509Certificate c) throws Exception {
            this.subject = c.getSubjectX500Principal().toString();
            this.issuer = c.getIssuerX500Principal().toString();
            this.serialNumber = c.getSerialNumber().toString(16);
            this.validFrom = c.getNotBefore().toInstant().toString();
            this.validTo = c.getNotAfter().toInstant().toString();

            List<Map<String, Object>> qc = parseQcStatements(c);
            if (!qc.isEmpty()) {
                System.out.println("  QC Statements: " + qc.size());
                for (Map<String, Object> s : qc) {
                    System.out.println("    " + s.get("oid") +
                            (s.containsKey("info") ? (" - " + s.get("info")) : ""));
                }
            }
            this.qcStatements = qc;
        }
    }

    public static List<Map<String, Object>> parseQcStatements(X509Certificate cert) throws Exception {
        byte[] ext = cert.getExtensionValue(Extension.qCStatements.getId());
        if (ext == null)
            return Collections.emptyList();

        // unwrap outer OCTET STRING
        ASN1Sequence seq = (ASN1Sequence) ASN1Sequence
                .fromByteArray(org.bouncycastle.asn1.DEROctetString.getInstance(ext).getOctets());

        List<Map<String, Object>> list = new ArrayList<>();
        for (int i = 0; i < seq.size(); i++) {
            QCStatement stmt = QCStatement.getInstance(seq.getObjectAt(i));
            Map<String, Object> m = new LinkedHashMap<>();
            ASN1ObjectIdentifier oid = stmt.getStatementId();
            m.put("oid", friendly.getOrDefault(oid, oid.getId()));

            ASN1Encodable info = stmt.getStatementInfo();
            if (info != null) {
                // example: LimitValue, RetentionPeriod, PDS-locations, etc.
                m.put("info", info.toString()); // already decoded
            }
            list.add(m);
        }
        return list;
    }

    public static void disableSSLChecks() throws Exception {
        // Create a trust manager that does not validate certificate chains
        javax.net.ssl.TrustManager[] trustAll = new javax.net.ssl.TrustManager[] {
                new javax.net.ssl.X509TrustManager() {
                    public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                        return null;
                    }

                    public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {
                    }

                    public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {
                    }
                }
        };

        // Install the all-trusting trust manager
        javax.net.ssl.SSLContext sc = javax.net.ssl.SSLContext.getInstance("SSL");
        sc.init(null, trustAll, new java.security.SecureRandom());
        javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());

        // Disable hostname verification
        javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier((s, sslSession) -> true);
    }

    private static String ts() {
        return java.time.LocalTime.now()
                .format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss.SSS"));
    }
}