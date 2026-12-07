package mz.isutc.gss.legacy;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Módulo legado, propositadamente em Java, que simula o mainframe de um banco
 * parceiro. Aceita XML e JSON e confirma a integridade SHA-256 da mensagem.
 */
public class LegacyBank {
    private static final Map<String, Transfer> STORE = new ConcurrentHashMap<>();
    private static Path dataFile;

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(getenv("LEGACY_PORT", "8443"));
        String p12 = getenv("LEGACY_P12", "/certs/legacy-bank.p12");
        char[] password = getenv("LEGACY_P12_PASSWORD", "gss-lab").toCharArray();
        dataFile = Path.of(getenv("LEGACY_DATA", "/var/lib/legacy/transfers.log"));
        Files.createDirectories(dataFile.getParent());
        load();

        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(p12))) {
            keyStore.load(in, password);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), null, null);

        HttpsServer server = HttpsServer.create(new InetSocketAddress(port), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/legacy/health", LegacyBank::health);
        server.createContext("/legacy/transfer", LegacyBank::transfer);
        server.createContext("/legacy/transfers", LegacyBank::list);
        server.setExecutor(null);
        System.out.println("Banco legado Java à escuta em HTTPS :" + port);
        server.start();
    }

    private static void health(HttpExchange exchange) throws IOException {
        send(exchange, 200, "application/json",
                "{\"status\":\"ok\",\"service\":\"legacy-bank\",\"language\":\"java\",\"protocol\":\"HTTPS\",\"stored\":"
                        + STORE.size() + "}");
    }

    private static void transfer(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            send(exchange, 405, "text/plain", "method");
            return;
        }
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String type = exchange.getRequestHeaders().getFirst("Content-Type");
        Map<String, String> fields = (type != null && type.contains("json")) ? parseJson(body) : parseXml(body);
        String txid = fields.getOrDefault("txid", "");
        String from = fields.getOrDefault("from", "");
        String to = fields.getOrDefault("to", "");
        String amount = fields.getOrDefault("amountCents", "");
        String currency = fields.getOrDefault("currency", "");
        String hash = fields.getOrDefault("sha256", "");
        if (txid.isEmpty() || from.isEmpty() || to.isEmpty() || amount.isEmpty() || hash.isEmpty()) {
            send(exchange, 400, "application/json", "{\"status\":\"REJECT_FIELDS\"}");
            return;
        }
        String canonical = txid + "|" + from + "|" + to + "|" + amount + "|" + currency;
        String computed = sha256(canonical);
        if (!computed.equalsIgnoreCase(hash)) {
            send(exchange, 422, "application/xml", ack(txid, "REJECT_HASH", hash));
            return;
        }
        Transfer previous = STORE.get(txid);
        if (previous == null) {
            Transfer created = new Transfer(txid, from, to, amount, currency, computed, Instant.now().toString());
            STORE.put(txid, created);
            append(created);
            System.out.println("ACK " + txid + " " + from + " -> " + to + " " + amount);
        }
        String accept = exchange.getRequestHeaders().getFirst("Accept");
        boolean wantJson = (type != null && type.contains("json")) || (accept != null && accept.contains("json"));
        if (wantJson) {
            send(exchange, 200, "application/json",
                    "{\"txid\":\"" + txid + "\",\"status\":\"ACK\",\"sha256\":\"" + computed
                            + "\",\"ackHash\":\"" + sha256(txid + "|ACK|" + computed) + "\",\"language\":\"java\"}");
        } else {
            send(exchange, 200, "application/xml", ack(txid, "ACK", computed));
        }
    }

    private static void list(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        if (path != null && path.startsWith("/legacy/transfers/") && "GET".equals(exchange.getRequestMethod())) {
            String txid = path.substring("/legacy/transfers/".length());
            Transfer found = STORE.get(txid);
            if (found == null) {
                send(exchange, 404, "application/xml", ack(txid, "UNKNOWN", ""));
                return;
            }
            send(exchange, 200, "application/xml", ack(found.txid, "ACK", found.hash));
            return;
        }
        StringBuilder json = new StringBuilder("{\"language\":\"java\",\"transfers\":[");
        boolean first = true;
        for (Transfer transfer : STORE.values()) {
            if (!first) json.append(',');
            first = false;
            json.append("{\"txid\":\"").append(transfer.txid)
                    .append("\",\"from\":\"").append(transfer.from)
                    .append("\",\"to\":\"").append(transfer.to)
                    .append("\",\"amountCents\":").append(transfer.amount)
                    .append(",\"currency\":\"").append(transfer.currency)
                    .append("\",\"sha256\":\"").append(transfer.hash)
                    .append("\",\"at\":\"").append(transfer.at).append("\"}");
        }
        json.append("]}");
        send(exchange, 200, "application/json", json.toString());
    }

    private static String ack(String txid, String status, String requestHash) {
        String ackHash = sha256(txid + "|" + status + "|" + requestHash);
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><legacyAck><txid>" + escape(txid)
                + "</txid><status>" + escape(status) + "</status><sha256>" + escape(requestHash)
                + "</sha256><ackHash>" + ackHash + "</ackHash><language>java</language></legacyAck>";
    }

    private static Map<String, String> parseXml(String body) {
        Map<String, String> fields = new LinkedHashMap<>();
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setExpandEntityReferences(false);
            Document document = factory.newDocumentBuilder()
                    .parse(new java.io.ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
            Element root = document.getDocumentElement();
            for (String tag : new String[]{"txid", "from", "to", "amountCents", "currency", "sha256"}) {
                var nodes = root.getElementsByTagName(tag);
                if (nodes.getLength() > 0) fields.put(tag, nodes.item(0).getTextContent().trim());
            }
        } catch (Exception ex) {
            System.out.println("XML rejeitado: " + ex.getMessage());
        }
        return fields;
    }

    private static Map<String, String> parseJson(String body) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("txid", jsonString(body, "txid"));
        fields.put("from", jsonString(body, "from"));
        fields.put("to", jsonString(body, "to"));
        fields.put("amountCents", jsonNumber(body, "amountCents"));
        fields.put("currency", jsonString(body, "currency"));
        fields.put("sha256", jsonString(body, "sha256"));
        return fields;
    }

    private static String jsonString(String body, String key) {
        Matcher matcher = Pattern.compile("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"").matcher(body);
        return matcher.find() ? matcher.group(1) : "";
    }

    private static String jsonNumber(String body, String key) {
        Matcher matcher = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\d+)").matcher(body);
        return matcher.find() ? matcher.group(1) : "";
    }

    private static String sha256(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] raw = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte value : raw) hex.append(String.format("%02x", value));
            return hex.toString();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static void load() throws IOException {
        if (!Files.exists(dataFile)) return;
        for (String line : Files.readAllLines(dataFile, StandardCharsets.UTF_8)) {
            String[] parts = line.split("\\|", 7);
            if (parts.length < 7) continue;
            STORE.put(parts[0], new Transfer(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]));
        }
    }

    private static synchronized void append(Transfer transfer) throws IOException {
        String line = String.join("|", transfer.txid, transfer.from, transfer.to, transfer.amount,
                transfer.currency, transfer.hash, transfer.at);
        Files.writeString(dataFile, line + "\n", StandardCharsets.UTF_8,
                Files.exists(dataFile) ? java.nio.file.StandardOpenOption.APPEND : java.nio.file.StandardOpenOption.CREATE);
    }

    private static void send(HttpExchange exchange, int code, String type, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", type + "; charset=utf-8");
        exchange.sendResponseHeaders(code, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String getenv(String key, String fallback) {
        String value = System.getenv(key);
        return value == null || value.isBlank() ? fallback : value;
    }

    private record Transfer(String txid, String from, String to, String amount, String currency, String hash, String at) {}
}
