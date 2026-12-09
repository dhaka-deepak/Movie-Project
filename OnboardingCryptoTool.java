import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputControl;
import javafx.scene.control.TitledPane;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Desktop tool for the Onboarding Web API request protocol.
 *
 * ENCRYPT  (client side):
 *   1. AES key  : random ASCII string of 16/24/32 chars; IV = first 16 bytes of that key
 *   2. AccessToken (HTTP header) = Base64( RSA/ECB/OAEPWITHSHA-256ANDMGF1PADDING( serverPublicKey, aesKey ) )
 *   3. encryptedData  = Base64( AES/CBC/PKCS5PADDING( aesKey, iv, plainJson ) )
 *   4. DigitalSignature = Base64( SHA256withRSA( clientPrivateKey, rawCipherBytes ) )   (raw bytes, not the base64 text)
 *   5. Body = { "RequestReferenceNumber", "encryptedData", "DigitalSignature" }
 *
 * DECRYPT  (server side): the reverse, using the server private key and the client public certificate.
 *
 * Only the JDK + JavaFX are needed. Keys are auto-detected from the folder this class / jar lives in.
 */
public class OnboardingCryptoTool extends Application {

    // ------------------------------------------------------------------ protocol constants (mirror the server)
    static final String RSA_CIPHER = "RSA/ECB/OAEPWITHSHA-256ANDMGF1PADDING";
    static final String AES_CIPHER = "AES/CBC/PKCS5PADDING";
    static final String SIG_ALGO = "SHA256withRSA";
    static final String DEFAULT_ALIAS = "eforexCer";
    static final String DEFAULT_PASSWORD = "password";

    private static final String MONO = "-fx-font-family: 'Consolas','Menlo','DejaVu Sans Mono',monospace; -fx-font-size: 12px;";

    // ------------------------------------------------------------------ UI state
    private Path appDir;

    private final TextField serverCertField = new TextField();   // A: server public cert  -> encrypts AccessToken
    private final TextField serverKsField = new TextField();     // B: server keystore     -> decrypts AccessToken
    private final TextField clientKsField = new TextField();     // C: client keystore     -> signs
    private final TextField clientCertField = new TextField();   // D: client public cert  -> verifies signature
    private final PasswordField pwdField = new PasswordField();
    private final PasswordField clientPwdField = new PasswordField();
    private final TextField aliasField = new TextField();

    private final TextArea plainArea = mono(new TextArea());
    private final TextField refField = new TextField();
    private final ComboBox<Integer> keyLenBox = new ComboBox<>();
    private final TextField customKeyField = new TextField();
    private final CheckBox prettyBody = new CheckBox("Pretty-print body");
    private final TextArea tokenOut = mono(new TextArea());
    private final TextArea bodyOut = mono(new TextArea());
    private final TextField keyUsedOut = mono(new TextField());

    private final TextArea decTokenArea = mono(new TextArea());
    private final TextArea decBodyArea = mono(new TextArea());
    private final TextField decKeyField = new TextField();
    private final Label verifyLabel = new Label(" ");
    private final TextField decKeyInfo = mono(new TextField());
    private final TextArea decOut = mono(new TextArea());

    private final Label statusLabel = new Label("Ready.");

    public static void main(String[] args) {
        launch(args);
    }

    @Override
    public void start(Stage stage) {
        appDir = findAppDir();

        BorderPane root = new BorderPane();
        root.setTop(buildKeyPane());

        TabPane tabs = new TabPane(buildEncryptTab(), buildDecryptTab());
        tabs.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        root.setCenter(tabs);

        statusLabel.setWrapText(true);
        statusLabel.setPadding(new Insets(6, 10, 6, 10));
        statusLabel.setMaxWidth(Double.MAX_VALUE);
        root.setBottom(statusLabel);

        stage.setTitle("Onboarding API – Encrypt / Decrypt Tool");
        stage.setScene(new Scene(root, 1100, 860));
        stage.show();

        autoDetectKeys();
    }

    // ================================================================== key section

    private Node buildKeyPane() {
        pwdField.setText(DEFAULT_PASSWORD);
        pwdField.setPrefWidth(130);
        clientPwdField.setPromptText("same as left");
        clientPwdField.setPrefWidth(130);
        aliasField.setPromptText("auto (" + DEFAULT_ALIAS + ")");
        aliasField.setPrefWidth(130);

        serverCertField.setPromptText("optional – defaults to the certificate inside the server keystore");
        serverKsField.setPromptText("PKCS12 (.p12/.pfx) or PKCS#8 PEM private key");
        clientKsField.setPromptText("optional – defaults to the server keystore (self-test)");
        clientCertField.setPromptText("optional – defaults to the certificate inside the signing keystore");

        GridPane g = new GridPane();
        g.setHgap(8);
        g.setVgap(6);
        g.setPadding(new Insets(8));
        ColumnConstraints c0 = new ColumnConstraints();
        c0.setMinWidth(250);
        ColumnConstraints c1 = new ColumnConstraints();
        c1.setHgrow(Priority.ALWAYS);
        g.getColumnConstraints().addAll(c0, c1, new ColumnConstraints());

        fileRow(g, 0, "Server public cert  (encrypts AccessToken)", serverCertField, false);
        fileRow(g, 1, "Server private key  (decrypts AccessToken)", serverKsField, true);
        fileRow(g, 2, "Client private key  (signs request)", clientKsField, true);
        fileRow(g, 3, "Client public cert  (verifies signature)", clientCertField, false);

        Button check = new Button("Check keys");
        check.setOnAction(e -> checkKeys());
        HBox pw = new HBox(8, new Label("Keystore password"), pwdField, new Label("Alias"), aliasField,
                new Label("Client keystore password"), clientPwdField, check);
        pw.setAlignment(Pos.CENTER_LEFT);
        g.add(pw, 0, 4, 3, 1);

        TitledPane tp = new TitledPane("Keys   (folder: " + appDir + ")", g);
        tp.setExpanded(true);
        return tp;
    }

    private void fileRow(GridPane g, int row, String label, TextField field, boolean keystore) {
        Button browse = new Button("Browse…");
        browse.setOnAction(e -> {
            FileChooser fc = new FileChooser();
            fc.setTitle(label.trim());
            if (Files.isDirectory(appDir)) {
                fc.setInitialDirectory(appDir.toFile());
            }
            if (keystore) {
                fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Keystore / private key",
                        "*.p12", "*.pfx", "*.pkcs12", "*.pem", "*.key"));
            } else {
                fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Certificate / public key",
                        "*.cer", "*.crt", "*.pem", "*.der"));
            }
            fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("All files", "*.*"));
            File f = fc.showOpenDialog(browse.getScene().getWindow());
            if (f != null) {
                field.setText(f.getAbsolutePath());
            }
        });
        g.add(new Label(label), 0, row);
        g.add(field, 1, row);
        g.add(browse, 2, row);
    }

    // ================================================================== encrypt tab

    private Tab buildEncryptTab() {
        // ---- left: input
        ComboBox<String> samples = new ComboBox<>();
        samples.getItems().addAll("Create Admin", "Create Company", "Enquire CE Customer");
        samples.setPromptText("Load sample…");
        samples.setOnAction(e -> {
            String s = samples.getValue();
            if (s != null) {
                plainArea.setText(sampleJson(s));
            }
        });
        Button fmt = new Button("Format");
        fmt.setOnAction(e -> reformat(plainArea, true));
        Button min = new Button("Minify");
        min.setOnAction(e -> reformat(plainArea, false));
        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        HBox plainBar = new HBox(8, new Label("Plain request (JSON)"), sp, samples, fmt, min);
        plainBar.setAlignment(Pos.CENTER_LEFT);

        plainArea.setPromptText("{ \"UniqueMessageID\": \"...\", ... }");

        refField.setPromptText("blank = generate");
        Button gen = new Button("Generate");
        gen.setOnAction(e -> refField.setText(newReference()));
        keyLenBox.getItems().addAll(16, 24, 32);
        keyLenBox.setValue(16);
        customKeyField.setPromptText("blank = random key");

        GridPane p = new GridPane();
        p.setHgap(8);
        p.setVgap(6);
        ColumnConstraints a = new ColumnConstraints();
        a.setMinWidth(160);
        ColumnConstraints b = new ColumnConstraints();
        b.setHgrow(Priority.ALWAYS);
        p.getColumnConstraints().addAll(a, b, new ColumnConstraints());
        p.add(new Label("RequestReferenceNumber"), 0, 0);
        p.add(refField, 1, 0);
        p.add(gen, 2, 0);
        p.add(new Label("AES key length (chars)"), 0, 1);
        p.add(keyLenBox, 1, 1);
        p.add(new Label("AES key (optional, ASCII)"), 0, 2);
        p.add(customKeyField, 1, 2, 2, 1);

        Button encrypt = new Button("Encrypt & Sign");
        encrypt.setDefaultButton(false);
        encrypt.setStyle("-fx-font-weight: bold;");
        encrypt.setMaxWidth(Double.MAX_VALUE);
        encrypt.setOnAction(e -> doEncrypt());

        VBox left = new VBox(8, plainBar, plainArea, p, prettyBody, encrypt);
        VBox.setVgrow(plainArea, Priority.ALWAYS);

        // ---- right: output
        tokenOut.setEditable(false);
        tokenOut.setWrapText(true);
        tokenOut.setPrefRowCount(5);
        bodyOut.setEditable(false);
        bodyOut.setWrapText(true);
        keyUsedOut.setEditable(false);

        VBox right = new VBox(8,
                titled("AccessToken  →  HTTP header \"AccessToken\"", tokenOut),
                copyBar(tokenOut),
                titled("Request body  →  POST payload", bodyOut),
                copyBar(bodyOut),
                new Label("AES key / IV used"),
                keyUsedOut);
        VBox.setVgrow(bodyOut, Priority.ALWAYS);

        HBox both = new HBox(12, left, right);
        HBox.setHgrow(left, Priority.ALWAYS);
        HBox.setHgrow(right, Priority.ALWAYS);
        left.setPrefWidth(500);
        right.setPrefWidth(500);
        both.setPadding(new Insets(10));

        Tab t = new Tab("Encrypt", both);
        return t;
    }

    private void doEncrypt() {
        try {
            String plain = plainArea.getText();
            if (plain == null || plain.trim().isEmpty()) {
                throw new IllegalArgumentException("The plain request is empty.");
            }
            String warning = "";
            try {
                Json.parse(plain);
            } catch (IllegalArgumentException ex) {
                warning = "  ⚠ plain text is not valid JSON (" + ex.getMessage() + ")";
            }

            byte[] aesKey;
            String custom = customKeyField.getText() == null ? "" : customKeyField.getText().trim();
            if (custom.isEmpty()) {
                aesKey = randomKey(keyLenBox.getValue()).getBytes(StandardCharsets.US_ASCII);
            } else {
                if (!StandardCharsets.US_ASCII.newEncoder().canEncode(custom)) {
                    throw new IllegalArgumentException("The AES key must be plain ASCII (the server converts it via a String).");
                }
                aesKey = custom.getBytes(StandardCharsets.US_ASCII);
            }
            Crypto.checkAesKey(aesKey);
            byte[] iv = Crypto.ivFromKey(aesKey);

            Keys.Pub serverPub = resolveEncryptionKey();
            Keys.Priv signKey = resolveSigningKey();

            String accessToken = Crypto.rsaEncrypt(serverPub.key, aesKey);
            String encrypted = Crypto.aesEncrypt(aesKey, iv, plain);
            byte[] cipherBytes = Base64.getDecoder().decode(encrypted);
            String signature = Crypto.sign(signKey.key, cipherBytes);

            String ref = refField.getText() == null ? "" : refField.getText().trim();
            if (ref.isEmpty()) {
                ref = newReference();
                refField.setText(ref);
            }

            Map<String, Object> env = new LinkedHashMap<>();
            env.put("RequestReferenceNumber", ref);
            env.put("encryptedData", encrypted);
            env.put("DigitalSignature", signature);

            tokenOut.setText(accessToken);
            bodyOut.setText(Json.write(env, prettyBody.isSelected()));
            keyUsedOut.setText("key = " + new String(aesKey, StandardCharsets.US_ASCII)
                    + "    IV = " + new String(iv, StandardCharsets.US_ASCII));

            // self-check of the signature against the configured verification key
            String self;
            try {
                Keys.Pub v = resolveVerifyKey();
                self = Crypto.verify(v.key, cipherBytes, Base64.getDecoder().decode(signature))
                        ? "  Signature self-check: OK."
                        : "  ⚠ Signature does NOT verify against the configured client public cert – the server will reject it unless it holds the certificate matching your signing key.";
            } catch (Exception ex) {
                self = "  (signature self-check skipped: " + brief(ex) + ")";
            }
            boolean bad = self.contains("⚠") || !warning.isEmpty();
            status("Encrypted with AES-" + (aesKey.length * 8) + ", token built with " + serverPub.source + "." + self + warning, bad);
        } catch (Exception ex) {
            error("Encrypt failed", ex);
        }
    }

    // ================================================================== decrypt tab

    private Tab buildDecryptTab() {
        decTokenArea.setPromptText("Value of the AccessToken header (Base64)");
        decTokenArea.setWrapText(true);
        decTokenArea.setPrefRowCount(5);
        decBodyArea.setPromptText("Request body JSON {RequestReferenceNumber, encryptedData, DigitalSignature}\n"
                + "– or just the raw Base64 encrypted data");
        decBodyArea.setWrapText(true);
        decKeyField.setPromptText("optional – overrides the AccessToken (use for decrypting responses encrypted with a known key)");

        Button dec = new Button("Decrypt & Verify");
        dec.setStyle("-fx-font-weight: bold;");
        dec.setMaxWidth(Double.MAX_VALUE);
        dec.setOnAction(e -> doDecrypt());

        VBox left = new VBox(8,
                new Label("AccessToken (header)"), decTokenArea,
                new Label("Encrypted request body"), decBodyArea,
                new Label("AES key (optional)"), decKeyField,
                dec);
        VBox.setVgrow(decBodyArea, Priority.ALWAYS);

        verifyLabel.setStyle("-fx-font-weight: bold;");
        verifyLabel.setWrapText(true);
        decKeyInfo.setEditable(false);
        decOut.setEditable(false);
        decOut.setWrapText(true);

        VBox right = new VBox(8,
                new Label("Digital signature"), verifyLabel,
                new Label("AES key / IV"), decKeyInfo,
                new Label("Decrypted request"), decOut,
                copyBar(decOut));
        VBox.setVgrow(decOut, Priority.ALWAYS);

        HBox both = new HBox(12, left, right);
        HBox.setHgrow(left, Priority.ALWAYS);
        HBox.setHgrow(right, Priority.ALWAYS);
        left.setPrefWidth(500);
        right.setPrefWidth(500);
        both.setPadding(new Insets(10));
        return new Tab("Decrypt", both);
    }

    private void doDecrypt() {
        verifyLabel.setText(" ");
        decKeyInfo.clear();
        decOut.clear();
        try {
            String body = decBodyArea.getText() == null ? "" : decBodyArea.getText().trim();
            if (body.isEmpty()) {
                throw new IllegalArgumentException("Paste the encrypted request body first.");
            }

            // ---- AES key
            byte[] aesKey;
            String override = decKeyField.getText() == null ? "" : decKeyField.getText().trim();
            if (!override.isEmpty()) {
                aesKey = override.getBytes(StandardCharsets.UTF_8);
            } else {
                String token = decTokenArea.getText() == null ? "" : decTokenArea.getText().replaceAll("\\s+", "");
                if (token.isEmpty()) {
                    throw new IllegalArgumentException("Provide the AccessToken (or type an AES key).");
                }
                Keys.Priv priv = resolveDecryptionKey();
                try {
                    aesKey = Crypto.rsaDecrypt(priv.key, Crypto.b64(token));
                } catch (GeneralSecurityException ex) {
                    throw new IllegalStateException("Could not decrypt the AccessToken with " + priv.source
                            + ". Wrong private key, or the token was encrypted with a different public key / OAEP setup.", ex);
                }
            }
            Crypto.checkAesKey(aesKey);
            byte[] iv = Crypto.ivFromKey(aesKey);
            decKeyInfo.setText("key = " + new String(aesKey, StandardCharsets.UTF_8)
                    + "    IV = " + new String(iv, StandardCharsets.UTF_8));

            // ---- body
            String encryptedData;
            String signature = null;
            if (body.startsWith("{")) {
                Object o = Json.parse(body);
                if (!(o instanceof Map)) {
                    throw new IllegalArgumentException("Body must be a JSON object.");
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> m = (Map<String, Object>) o;
                encryptedData = Json.getString(m, "encryptedData");
                if (encryptedData == null) {
                    throw new IllegalArgumentException("Body JSON has no \"encryptedData\" field.");
                }
                signature = Json.getString(m, "DigitalSignature");
            } else {
                encryptedData = body;
            }
            byte[] cipherBytes = Crypto.b64(encryptedData);

            // ---- signature
            if (signature == null) {
                setVerify("Not present – signature not checked", null);
            } else {
                try {
                    Keys.Pub pub = resolveVerifyKey();
                    boolean ok = Crypto.verify(pub.key, cipherBytes, Crypto.b64(signature));
                    if (ok) {
                        setVerify("✔ VALID  (verified with " + pub.source + ")", true);
                    } else {
                        setVerify("✘ INVALID  (checked with " + pub.source + ") – the server would reject this request", false);
                    }
                } catch (Exception ex) {
                    setVerify("Could not verify: " + brief(ex), false);
                }
            }

            // ---- AES decrypt
            byte[] plainBytes;
            try {
                plainBytes = Crypto.aesDecrypt(aesKey, iv, cipherBytes);
            } catch (GeneralSecurityException ex) {
                throw new IllegalStateException("AES decryption failed – wrong AES key/IV or corrupted data.", ex);
            }
            String plain = new String(plainBytes, StandardCharsets.UTF_8);
            String shown = plain;
            try {
                shown = Json.write(Json.parse(plain), true);
            } catch (IllegalArgumentException ignored) {
                // not JSON – show as is
            }
            decOut.setText(shown);
            status("Decrypted " + plainBytes.length + " bytes.", false);
        } catch (Exception ex) {
            error("Decrypt failed", ex);
        }
    }

    private void setVerify(String text, Boolean ok) {
        verifyLabel.setText(text);
        verifyLabel.setStyle("-fx-font-weight: bold; -fx-text-fill: "
                + (ok == null ? "#666666" : ok ? "#1b7f3b" : "#c0262d") + ";");
    }

    // ================================================================== key resolution

    private char[] serverPwd() {
        return (pwdField.getText() == null ? "" : pwdField.getText()).toCharArray();
    }

    private char[] clientPwd() {
        String t = clientPwdField.getText();
        return (t == null || t.isEmpty() ? serverPwd() : t.toCharArray());
    }

    private static String t(TextField f) {
        return f.getText() == null ? "" : f.getText().trim();
    }

    private Keys.Pub resolveEncryptionKey() throws Exception {
        return Keys.loadPublic(t(serverCertField), t(serverKsField), serverPwd(), t(aliasField), "server public key");
    }

    private Keys.Priv resolveDecryptionKey() throws Exception {
        if (t(serverKsField).isEmpty()) {
            throw new IllegalStateException("Server private key not set – select the server keystore (PKCS12) in the Keys section.");
        }
        return Keys.loadPrivate(t(serverKsField), serverPwd(), t(aliasField));
    }

    private Keys.Priv resolveSigningKey() throws Exception {
        String path = t(clientKsField);
        char[] pw = clientPwd();
        if (path.isEmpty()) {
            path = t(serverKsField);
            pw = serverPwd();
        }
        if (path.isEmpty()) {
            throw new IllegalStateException("No signing key – select the client private key (or a keystore) in the Keys section.");
        }
        return Keys.loadPrivate(path, pw, t(aliasField));
    }

    private Keys.Pub resolveVerifyKey() throws Exception {
        String ks = t(clientKsField);
        char[] pw = clientPwd();
        if (ks.isEmpty()) {
            ks = t(serverKsField);
            pw = serverPwd();
        }
        return Keys.loadPublic(t(clientCertField), ks, pw, t(aliasField), "client public key");
    }

    private void checkKeys() {
        StringBuilder sb = new StringBuilder();
        Keys.Pub sPub = null, cPub = null;
        Keys.Priv sPriv = null, cPriv = null;

        try { sPub = resolveEncryptionKey(); sb.append("Server public key  : ").append(sPub.describe()).append('\n'); }
        catch (Exception e) { sb.append("Server public key  : ✘ ").append(brief(e)).append('\n'); }
        try { sPriv = resolveDecryptionKey(); sb.append("Server private key : ").append(sPriv.describe()).append('\n'); }
        catch (Exception e) { sb.append("Server private key : ✘ ").append(brief(e)).append('\n'); }
        try { cPriv = resolveSigningKey(); sb.append("Client private key : ").append(cPriv.describe()).append('\n'); }
        catch (Exception e) { sb.append("Client private key : ✘ ").append(brief(e)).append('\n'); }
        try { cPub = resolveVerifyKey(); sb.append("Client public key  : ").append(cPub.describe()).append('\n'); }
        catch (Exception e) { sb.append("Client public key  : ✘ ").append(brief(e)).append('\n'); }

        sb.append('\n');
        sb.append("Server public ↔ private : ").append(pairResult(sPub, sPriv)).append('\n');
        sb.append("Client public ↔ private : ").append(pairResult(cPub, cPriv)).append('\n');
        sb.append("\nA \"MISMATCH\" is expected when public/private halves belong to different parties.\n");
        sb.append("Round-trip self tests need a matching pair on both sides.");

        Alert a = new Alert(Alert.AlertType.INFORMATION);
        a.setTitle("Key check");
        a.setHeaderText("Resolved keys");
        TextArea ta = mono(new TextArea(sb.toString()));
        ta.setEditable(false);
        ta.setPrefSize(820, 260);
        a.getDialogPane().setContent(ta);
        a.showAndWait();
    }

    private static String pairResult(Keys.Pub pub, Keys.Priv priv) {
        if (pub == null || priv == null) {
            return "n/a";
        }
        if (pub.key instanceof RSAKey && priv.key instanceof RSAKey) {
            return ((RSAKey) pub.key).getModulus().equals(((RSAKey) priv.key).getModulus()) ? "MATCH" : "MISMATCH";
        }
        return "n/a";
    }

    // ================================================================== auto-detect keys in the app folder

    private static Path findAppDir() {
        try {
            URL u = OnboardingCryptoTool.class.getProtectionDomain().getCodeSource().getLocation();
            Path p = Paths.get(u.toURI());
            Path d = Files.isDirectory(p) ? p : p.getParent();
            if (d != null && Files.isDirectory(d)) {
                return d.toAbsolutePath();
            }
        } catch (Exception ignored) {
            // fall through
        }
        return Paths.get(System.getProperty("user.dir")).toAbsolutePath();
    }

    private void autoDetectKeys() {
        List<Path> dirs = new ArrayList<>();
        dirs.add(appDir);
        Path cwd = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        if (!cwd.equals(appDir)) {
            dirs.add(cwd);
        }
        List<Path> keystores = new ArrayList<>();
        List<Path> certs = new ArrayList<>();
        for (Path d : dirs) {
            List<Path> files = new ArrayList<>();
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(d)) {
                for (Path f : ds) {
                    if (Files.isRegularFile(f)) {
                        files.add(f);
                    }
                }
            } catch (IOException ignored) {
                continue;
            }
            Collections.sort(files);
            for (Path f : files) {
                String n = f.getFileName().toString().toLowerCase();
                if (n.endsWith(".p12") || n.endsWith(".pfx") || n.endsWith(".pkcs12")) {
                    keystores.add(f);
                } else if (n.endsWith(".cer") || n.endsWith(".crt") || n.endsWith(".der")) {
                    certs.add(f);
                }
            }
            if (!keystores.isEmpty() || !certs.isEmpty()) {
                break;
            }
        }

        // Prefer the keystore that opens with the default password and holds the server alias.
        Path ks = null;
        int best = -1;
        for (Path k : keystores) {
            int score = 0;
            try {
                KeyStore store = Keys.openKeystore(k.toString(), DEFAULT_PASSWORD.toCharArray());
                score = 1 + (store.containsAlias(DEFAULT_ALIAS) ? 2 : 0);
            } catch (Exception ignored) {
                // wrong password or unreadable -> score 0
            }
            if (score > best) {
                best = score;
                ks = k;
            }
        }
        Path cert = certs.isEmpty() ? null : certs.get(0);

        if (ks != null) {
            serverKsField.setText(ks.toString());
        }
        if (cert != null) {
            clientCertField.setText(cert.toString());
        }
        if (ks == null && cert == null) {
            status("No keystore/certificate found next to the tool – pick them in the Keys section.", true);
            return;
        }

        String base = "Auto-detected  keystore: " + (ks == null ? "–" : ks.getFileName())
                + "   certificate: " + (cert == null ? "–" : cert.getFileName());
        boolean several = keystores.size() > 1 || certs.size() > 1;

        // Is the .cer the public half of the .pkcs12 private key? Then one pair serves every operation.
        if (ks != null && cert != null) {
            try {
                Keys.Pub fromCert = Keys.loadPublic(cert.toString(), "", new char[0], "", "cert");
                Keys.Pub fromKs = Keys.loadPublic("", ks.toString(), DEFAULT_PASSWORD.toCharArray(), "", "keystore");
                if (fromCert.key instanceof RSAKey && fromKs.key instanceof RSAKey
                        && ((RSAKey) fromCert.key).getModulus().equals(((RSAKey) fromKs.key).getModulus())) {
                    serverCertField.setText(cert.toString());
                    status(base + "  → they are a MATCHING key pair: encrypt, sign, decrypt and verify all work end-to-end."
                            + (several ? "  (several candidates found – please verify)" : ""), several);
                    return;
                }
                status(base + "  ⚠ the certificate does NOT match the keystore's key. The certificate is used to verify signatures; "
                        + "AccessToken encryption uses the cert inside the keystore, and signing uses the keystore key "
                        + "unless you set a Client private key." + (several ? "  (several candidates found)" : ""), true);
                return;
            } catch (Exception ignored) {
                // keystore password differs from the default – fall through to the generic message
            }
        }
        status(base + (several ? "   (several candidates found – please verify)" : "")
                + "   → enter the keystore password and press \"Check keys\".", several);
    }

    // ================================================================== small UI helpers

    private static <T extends TextInputControl> T mono(T c) {
        c.setStyle(MONO);
        return c;
    }

    private static Node titled(String title, Node n) {
        VBox v = new VBox(4, new Label(title), n);
        VBox.setVgrow(n, Priority.ALWAYS);
        return v;
    }

    private HBox copyBar(TextInputControl src) {
        Button b = new Button("Copy");
        b.setOnAction(e -> {
            ClipboardContent cc = new ClipboardContent();
            cc.putString(src.getText() == null ? "" : src.getText());
            Clipboard.getSystemClipboard().setContent(cc);
            status("Copied to clipboard.", false);
        });
        HBox h = new HBox(b);
        h.setAlignment(Pos.CENTER_RIGHT);
        return h;
    }

    private void reformat(TextArea area, boolean pretty) {
        try {
            area.setText(Json.write(Json.parse(area.getText()), pretty));
            status(pretty ? "Formatted." : "Minified.", false);
        } catch (Exception ex) {
            error("Not valid JSON", ex);
        }
    }

    private void status(String msg, boolean warn) {
        statusLabel.setText(msg);
        statusLabel.setStyle("-fx-background-color: " + (warn ? "#fff3cd" : "#e8f3ea") + ";");
    }

    private void error(String title, Throwable t) {
        String msg = brief(t);
        status(title + ": " + msg, true);
        statusLabel.setStyle("-fx-background-color: #f8d7da;");
        Alert a = new Alert(Alert.AlertType.ERROR, msg, ButtonType.OK);
        a.setHeaderText(title);
        a.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
        a.showAndWait();
    }

    private static String brief(Throwable t) {
        String m = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
        Throwable c = t.getCause();
        if (c != null && c != t && c.getMessage() != null && !m.contains(c.getMessage())) {
            m += "  [" + c.getClass().getSimpleName() + ": " + c.getMessage() + "]";
        }
        return m;
    }

    private static String newReference() {
        return "REQ" + new SimpleDateFormat("yyyyMMddHHmmssSSS").format(new Date());
    }

    private static String randomKey(int len) {
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        SecureRandom r = new SecureRandom();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i++) {
            sb.append(chars.charAt(r.nextInt(chars.length())));
        }
        return sb.toString();
    }

    private static String sampleJson(String name) {
        Map<String, Object> m = new LinkedHashMap<>();
        String uid = "UMID" + new SimpleDateFormat("yyyyMMddHHmmss").format(new Date());
        m.put("UniqueMessageID", uid);
        switch (name) {
            case "Create Admin":
                m.put("CIFNumber", "12345678901");
                m.put("CIFHomeBranchCode", "00001");
                m.put("CompanyID", "COMP001");
                m.put("CompanyGroupID", "GRP001");
                m.put("AdminID", "ADMIN001");
                m.put("AdminName", "Admin Name");
                m.put("AdminDesignation", "Manager");
                m.put("EmailAddress", "admin@example.com");
                m.put("MobileNo", "9999999999");
                m.put("MakerID", "MAKER01");
                m.put("CheckerID", "CHECKER01");
                m.put("AdminPassword", "");
                break;
            case "Create Company":
                m.put("CIFHomeBranchCode", "00001");
                m.put("CIFNumber", "12345678901");
                m.put("CompanyID", "COMP001");
                m.put("CompanyActiveStatus", "Y");
                m.put("IsBank", "N");
                m.put("MakerID", "MAKER01");
                m.put("CheckerID", "CHECKER01");
                m.put("CompanyName", "Company Name");
                m.put("CompanyAddress", "Address");
                break;
            default: // Enquire CE Customer
                m.put("CIFNumber", "12345678901");
                break;
        }
        return Json.write(m, true);
    }

    // ================================================================== crypto (identical algorithms to the server)

    static final class Crypto {

        static void checkAesKey(byte[] key) {
            int n = key.length;
            if (n != 16 && n != 24 && n != 32) {
                throw new IllegalArgumentException("AES key must be 16, 24 or 32 bytes long (got " + n + ").");
            }
        }

        /** Server: IVKey = Arrays.copyOfRange(aesKey.getBytes(), 0, 16) */
        static byte[] ivFromKey(byte[] key) {
            return Arrays.copyOfRange(key, 0, 16);
        }

        /** Strict Base64 (as the server's Base64.getDecoder()), after removing whitespace pasted from emails/logs. */
        static byte[] b64(String s) {
            return Base64.getDecoder().decode(s.replaceAll("\\s+", ""));
        }

        static String aesEncrypt(byte[] key, byte[] iv, String plain) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance(AES_CIPHER);
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            // no line breaks in the Base64 – the server decodes with the strict java.util decoder
            return Base64.getEncoder().encodeToString(c.doFinal(plain.getBytes(StandardCharsets.UTF_8)));
        }

        static byte[] aesDecrypt(byte[] key, byte[] iv, byte[] cipherBytes) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance(AES_CIPHER);
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return c.doFinal(cipherBytes);
        }

        static String rsaEncrypt(PublicKey pub, byte[] data) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance(RSA_CIPHER);
            c.init(Cipher.ENCRYPT_MODE, pub);
            return Base64.getEncoder().encodeToString(c.doFinal(data));
        }

        static byte[] rsaDecrypt(PrivateKey priv, byte[] data) throws GeneralSecurityException {
            Cipher c = Cipher.getInstance(RSA_CIPHER);
            c.init(Cipher.DECRYPT_MODE, priv);
            return c.doFinal(data);
        }

        /** Signs the RAW cipher bytes (the server verifies over Base64-decoded encryptedData). */
        static String sign(PrivateKey priv, byte[] data) throws GeneralSecurityException {
            Signature s = Signature.getInstance(SIG_ALGO);
            s.initSign(priv);
            s.update(data);
            return Base64.getEncoder().encodeToString(s.sign());
        }

        static boolean verify(PublicKey pub, byte[] data, byte[] sig) throws GeneralSecurityException {
            Signature s = Signature.getInstance(SIG_ALGO);
            s.initVerify(pub);
            s.update(data);
            try {
                return s.verify(sig);
            } catch (java.security.SignatureException e) {
                return false;
            }
        }
    }

    // ================================================================== key loading

    static final class Keys {

        static final class Pub {
            PublicKey key;
            String source;
            X509Certificate cert;

            String describe() {
                StringBuilder sb = new StringBuilder(source);
                if (key instanceof RSAKey) {
                    sb.append(" | RSA-").append(((RSAKey) key).getModulus().bitLength());
                }
                if (cert != null) {
                    sb.append(" | ").append(cert.getSubjectX500Principal().getName());
                    sb.append(" | valid until ").append(new SimpleDateFormat("yyyy-MM-dd").format(cert.getNotAfter()));
                    if (cert.getNotAfter().before(new Date())) {
                        sb.append(" (EXPIRED)");
                    }
                }
                return sb.toString();
            }
        }

        static final class Priv {
            PrivateKey key;
            String source;

            String describe() {
                String s = source;
                if (key instanceof RSAKey) {
                    s += " | RSA-" + ((RSAKey) key).getModulus().bitLength();
                }
                return s;
            }
        }

        static Pub loadPublic(String certPath, String ksPath, char[] ksPwd, String alias, String what) throws Exception {
            Pub p = new Pub();
            if (!certPath.isEmpty()) {
                byte[] data = Files.readAllBytes(Paths.get(certPath));
                String txt = new String(data, StandardCharsets.ISO_8859_1);
                String name = Paths.get(certPath).getFileName().toString();
                byte[] der = pemBody(txt, "PUBLIC KEY");
                if (der != null) {
                    p.key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
                    p.source = "public key file " + name;
                    return p;
                }
                try (InputStream in = new ByteArrayInputStream(data)) {
                    Certificate c = CertificateFactory.getInstance("X.509").generateCertificate(in);
                    p.key = c.getPublicKey();
                    p.source = "certificate " + name;
                    if (c instanceof X509Certificate) {
                        p.cert = (X509Certificate) c;
                    }
                }
                return p;
            }
            if (!ksPath.isEmpty()) {
                KeyStore ks = openKeystore(ksPath, ksPwd);
                String a = pickAlias(ks, alias);
                Certificate c = ks.getCertificate(a);
                if (c == null) {
                    throw new IllegalStateException("Alias '" + a + "' in " + ksPath + " has no certificate.");
                }
                p.key = c.getPublicKey();
                p.source = "certificate in keystore " + Paths.get(ksPath).getFileName() + " (alias " + a + ")";
                if (c instanceof X509Certificate) {
                    p.cert = (X509Certificate) c;
                }
                return p;
            }
            throw new IllegalStateException("No " + what + " configured – select a certificate or a keystore in the Keys section.");
        }

        static Priv loadPrivate(String path, char[] pwd, String alias) throws Exception {
            byte[] data = Files.readAllBytes(Paths.get(path));
            String txt = new String(data, StandardCharsets.ISO_8859_1);
            String name = Paths.get(path).getFileName().toString();
            Priv p = new Priv();

            byte[] der = pemBody(txt, "PRIVATE KEY");
            if (der != null) {
                p.key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
                p.source = "PEM private key " + name;
                return p;
            }
            if (txt.contains("-----BEGIN RSA PRIVATE KEY-----") || txt.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
                throw new IllegalStateException("Unsupported PEM format in " + name + ". Convert it to an unencrypted PKCS#8 key or a PKCS12 file, e.g. "
                        + "'openssl pkcs8 -topk8 -nocrypt -in key.pem -out key8.pem'.");
            }
            KeyStore ks = openKeystore(path, pwd);
            String a = pickAlias(ks, alias);
            Key k = ks.getKey(a, pwd);
            if (!(k instanceof PrivateKey)) {
                throw new IllegalStateException("Alias '" + a + "' in " + name + " does not hold a private key.");
            }
            p.key = (PrivateKey) k;
            p.source = "keystore " + name + " (alias " + a + ")";
            return p;
        }

        static KeyStore openKeystore(String path, char[] pwd) throws Exception {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(Paths.get(path))) {
                ks.load(in, pwd);
            }
            return ks;
        }

        /** Requested alias if present, else the server's usual 'eforexCer', else the first key entry, else the first alias. */
        static String pickAlias(KeyStore ks, String wanted) throws KeyStoreException {
            if (wanted != null && !wanted.isEmpty() && ks.containsAlias(wanted)) {
                return wanted;
            }
            if (ks.containsAlias(DEFAULT_ALIAS)) {
                return DEFAULT_ALIAS;
            }
            String first = null;
            Enumeration<String> en = ks.aliases();
            while (en.hasMoreElements()) {
                String a = en.nextElement();
                if (first == null) {
                    first = a;
                }
                if (ks.isKeyEntry(a)) {
                    return a;
                }
            }
            if (first == null) {
                throw new KeyStoreException("The keystore contains no entries.");
            }
            return first;
        }

        static byte[] pemBody(String txt, String label) {
            String begin = "-----BEGIN " + label + "-----";
            String end = "-----END " + label + "-----";
            int s = txt.indexOf(begin);
            int e = txt.indexOf(end);
            if (s < 0 || e < 0 || e < s) {
                return null;
            }
            return Base64.getDecoder().decode(txt.substring(s + begin.length(), e).replaceAll("\\s+", ""));
        }
    }

    // ================================================================== minimal JSON (no external dependency)

    static final class Json {
        static final Object NULL = new Object();

        static final class Num {
            final String raw;
            Num(String raw) { this.raw = raw; }
        }

        private final String s;
        private int p;

        private Json(String s) { this.s = s; }

        static Object parse(String text) {
            if (text == null) {
                throw new IllegalArgumentException("empty input");
            }
            Json j = new Json(text);
            j.ws();
            Object v = j.value();
            j.ws();
            if (j.p != j.s.length()) {
                throw j.err("Unexpected trailing content");
            }
            return v;
        }

        /** Case-insensitive lookup of a top-level string/number/boolean field. */
        static String getString(Map<String, Object> m, String key) {
            for (Map.Entry<String, Object> e : m.entrySet()) {
                if (e.getKey().equalsIgnoreCase(key)) {
                    Object v = e.getValue();
                    if (v instanceof String) return (String) v;
                    if (v instanceof Num) return ((Num) v).raw;
                    if (v instanceof Boolean) return v.toString();
                    return null;
                }
            }
            return null;
        }

        private IllegalArgumentException err(String m) {
            return new IllegalArgumentException(m + " at position " + p);
        }

        private void ws() {
            while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++;
        }

        private char peek() {
            if (p >= s.length()) throw err("Unexpected end of input");
            return s.charAt(p);
        }

        private void expect(char c) {
            if (peek() != c) throw err("Expected '" + c + "'");
            p++;
        }

        private Object value() {
            char c = peek();
            switch (c) {
                case '{': return object();
                case '[': return array();
                case '"': return string();
                case 't': lit("true"); return Boolean.TRUE;
                case 'f': lit("false"); return Boolean.FALSE;
                case 'n': lit("null"); return NULL;
                default: return number();
            }
        }

        private void lit(String w) {
            if (!s.startsWith(w, p)) throw err("Unexpected token");
            p += w.length();
        }

        private Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            p++;
            ws();
            if (peek() == '}') { p++; return m; }
            while (true) {
                ws();
                if (peek() != '"') throw err("Expected a string key");
                String k = string();
                ws();
                expect(':');
                ws();
                m.put(k, value());
                ws();
                char c = peek();
                p++;
                if (c == '}') return m;
                if (c != ',') { p--; throw err("Expected ',' or '}'"); }
            }
        }

        private List<Object> array() {
            List<Object> l = new ArrayList<>();
            p++;
            ws();
            if (peek() == ']') { p++; return l; }
            while (true) {
                ws();
                l.add(value());
                ws();
                char c = peek();
                p++;
                if (c == ']') return l;
                if (c != ',') { p--; throw err("Expected ',' or ']'"); }
            }
        }

        private String string() {
            p++;
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (p >= s.length()) throw err("Unterminated string");
                char c = s.charAt(p++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (p >= s.length()) throw err("Unterminated escape");
                    char e = s.charAt(p++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (p + 4 > s.length()) throw err("Bad unicode escape");
                            sb.append((char) Integer.parseInt(s.substring(p, p + 4), 16));
                            p += 4;
                            break;
                        default: throw err("Bad escape");
                    }
                } else {
                    sb.append(c);
                }
            }
        }

        private Object number() {
            int st = p;
            while (p < s.length() && "+-0123456789.eE".indexOf(s.charAt(p)) >= 0) p++;
            if (st == p) throw err("Unexpected character '" + s.charAt(p) + "'");
            return new Num(s.substring(st, p));
        }

        // ---- writer
        static String write(Object v, boolean pretty) {
            StringBuilder sb = new StringBuilder();
            w(sb, v, pretty, 0);
            return sb.toString();
        }

        private static void nl(StringBuilder sb, boolean pretty, int lvl) {
            if (!pretty) return;
            sb.append('\n');
            for (int i = 0; i < lvl; i++) sb.append("  ");
        }

        private static void w(StringBuilder sb, Object v, boolean pretty, int lvl) {
            if (v == null || v == NULL) {
                sb.append("null");
            } else if (v instanceof String) {
                quote(sb, (String) v);
            } else if (v instanceof Num) {
                sb.append(((Num) v).raw);
            } else if (v instanceof Boolean) {
                sb.append(v);
            } else if (v instanceof Map) {
                Map<?, ?> m = (Map<?, ?>) v;
                if (m.isEmpty()) { sb.append("{}"); return; }
                sb.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    if (!first) sb.append(',');
                    first = false;
                    nl(sb, pretty, lvl + 1);
                    quote(sb, String.valueOf(e.getKey()));
                    sb.append(pretty ? ": " : ":");
                    w(sb, e.getValue(), pretty, lvl + 1);
                }
                nl(sb, pretty, lvl);
                sb.append('}');
            } else if (v instanceof List) {
                List<?> l = (List<?>) v;
                if (l.isEmpty()) { sb.append("[]"); return; }
                sb.append('[');
                boolean first = true;
                for (Object o : l) {
                    if (!first) sb.append(',');
                    first = false;
                    nl(sb, pretty, lvl + 1);
                    w(sb, o, pretty, lvl + 1);
                }
                nl(sb, pretty, lvl);
                sb.append(']');
            } else {
                quote(sb, String.valueOf(v));
            }
        }

        private static void quote(StringBuilder sb, String str) {
            sb.append('"');
            for (int i = 0; i < str.length(); i++) {
                char c = str.charAt(i);
                switch (c) {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    case '\b': sb.append("\\b"); break;
                    case '\f': sb.append("\\f"); break;
                    default:
                        if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                        else sb.append(c);
                }
            }
            sb.append('"');
        }
    }
}
