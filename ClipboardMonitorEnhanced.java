import java.awt.*;
import java.awt.datatransfer.*;
import java.io.FileWriter;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;

/**
 * Enhanced clipboard monitor:
 * - Detects high-risk content (Passwords, Credit Cards, Aadhaar, API Keys) and immediately clears the clipboard.
 * - Detects medium-risk content (Emails, IFSC, Passport-like) and logs/notifies (but does NOT clear).
 * - Logs all detections to 'clipboard_alerts_masked.txt' with masked data.
 * - Works universally across all applications and websites via the System Clipboard.
 */
public class ClipboardMonitorEnhanced {

    // --- CONFIGURATION ---
    private static final boolean AUTO_CLEAR_CLIPBOARD = true; // IMPORTANT: Set to true for instant deletion
    private static final boolean SHOW_POPUP_FOR_HIGH_RISK = true; 
    private static final String LOG_FILE = "clipboard_alerts_masked.txt";
    private static final long MONITOR_INTERVAL_SECONDS = 1; // Check clipboard every 1 second

    // --- PATTERN STRUCTURE ---
    private static final class PatternInfo {
        final Pattern pattern;
        final String label;
        final String severity; // HIGH, MEDIUM, LOW

        PatternInfo(Pattern p, String l, String s) { pattern = p; label = l; severity = s; }
    }

    // --- SENSITIVE DATA DEFINITIONS ---
    private static final Map<String, PatternInfo> PATTERNS = new LinkedHashMap<>();
    static {
        // HIGH-RISK: Triggers clipboard clear (instant deletion)
        PATTERNS.put("PASSWORD", new PatternInfo(Pattern.compile("(?i)(password|pass)[:=]\\s*\\S{6,}"), "Password-like String", "HIGH"));
        // Credit card numbers (13-16 digits, allowing common separators)
        PATTERNS.put("CREDIT_CARD", new PatternInfo(Pattern.compile("\\b\\d{4}[ -]?\\d{4}[ -]?\\d{4}([ -]?\\d{1,4})\\b"), "Credit-Card-like number", "HIGH"));
        // API Key (e.g., standard prefixes like sk- followed by long string)
        PATTERNS.put("API_KEY", new PatternInfo(Pattern.compile("(?i)sk-[a-zA-Z0-9]{32,64}"), "API Key (sk-...) Bounded", "HIGH"));
        // Bank Account Number (9 to 18 digits common range)
        PATTERNS.put("ACCOUNT_PLACEHOLDER", new PatternInfo(Pattern.compile("\\b\\d{9,18}\\b"), "Bank Account Number", "HIGH"));
        // Aadhaar-like (12 digits or formatted with spaces)
        PATTERNS.put("AADHAAR", new PatternInfo(Pattern.compile("\\b\\d{4}\\s?\\d{4}\\s?\\d{4}\\b"), "Aadhaar-like number (12 digits)", "HIGH"));
        
        // MEDIUM-RISK: Logs and notifies, but DOES NOT clear the clipboard
        PATTERNS.put("EMAIL", new PatternInfo(Pattern.compile("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-z]{2,}"), "Email address", "MEDIUM"));
        // IFSC-like (4 letters, 1 zero, 6 alphanumeric)
        PATTERNS.put("IFSC", new PatternInfo(Pattern.compile("\\b[A-Z]{4}0[A-Z0-9]{6}\\b", Pattern.CASE_INSENSITIVE), "IFSC-like code", "MEDIUM"));
        // Passport-like (alphanumeric structure)
        PATTERNS.put("PASSPORT", new PatternInfo(Pattern.compile("\\b[A-Z]{1,2}\\d{6,8}[A-Z]?\\b", Pattern.CASE_INSENSITIVE), "Passport-like", "MEDIUM"));
    }

    private static TrayIcon trayIcon = null;

    // --- MAIN EXECUTION ---
    public static void main(String[] args) {
        System.out.println("Enhanced Clipboard Monitor Started...");

        setupTray();
        Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
        // lastContent is used to track the last copied item to avoid spamming logs/notifications
        final String[] lastContent = {""};

        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
        Runnable clipboardTask = () -> {
            try {
                Transferable t = clipboard.getContents(null); 
                if (t != null && t.isDataFlavorSupported(DataFlavor.stringFlavor)) {
                    String data = (String) t.getTransferData(DataFlavor.stringFlavor);

                    if (!data.isEmpty() && !data.equals(lastContent[0])) {
                        lastContent[0] = data;

                        boolean highRiskDetected = false;
                        
                        // Scan data against all defined patterns
                        for (Map.Entry<String, PatternInfo> e : PATTERNS.entrySet()) {
                            PatternInfo pi = e.getValue();
                            Matcher m = pi.pattern.matcher(data);
                            while (m.find()) {
                                String found = m.group();
                                String masked = maskForType(e.getKey(), found);
                                
                                // Set flag for clipboard clearing
                                if ("HIGH".equalsIgnoreCase(pi.severity)) {
                                    highRiskDetected = true;
                                }

                                // Log masked data
                                logToFile(pi.label, pi.severity, masked);

                                // Notify user via system tray
                                sendTrayNotification(pi.label + " detected (" + pi.severity + ")", masked);

                                // Show popup for HIGH-RISK detections
                                if ("HIGH".equalsIgnoreCase(pi.severity) && SHOW_POPUP_FOR_HIGH_RISK) {
                                    String popText = "Detected HIGH-RISK data. Clipboard was cleared.\nType: " + pi.label + "\nValue: " + masked;
                                    SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(null, popText, "🚨 HIGH RISK DATA ALERT", JOptionPane.WARNING_MESSAGE));
                                }
                            }
                        }
                        
                        // *** IMMEDIATE CLIPBOARD CLEARING LOGIC ***
                        if (highRiskDetected && AUTO_CLEAR_CLIPBOARD) {
                            // Reset lastContent *before* clearing to prevent the empty clipboard from being logged
                            lastContent[0] = ""; 
                            clearClipboard(clipboard);
                        }
                    }
                }
            } catch (HeadlessException | UnsupportedFlavorException | IOException | IllegalStateException e) {
                // Ignore general read errors
            }
            // Ignore if the clipboard is momentarily busy
            
        };

        scheduler.scheduleAtFixedRate(clipboardTask, 0, MONITOR_INTERVAL_SECONDS, TimeUnit.SECONDS);
    }

    // --- UTILITY FUNCTIONS ---

    /**
     * Creates a simple Image programmatically for the System Tray to avoid file I/O errors.
     */
    private static Image createSimpleIcon() {
        int size = 16;
        // Create a simple 16x16 red square to signify "monitoring"
        Image image = new java.awt.image.BufferedImage(size, size, java.awt.image.BufferedImage.TYPE_INT_RGB);
        Graphics g = image.getGraphics();
        g.setColor(Color.RED);
        g.fillRect(0, 0, size, size);
        g.dispose();
        return image;
    }
    
    private static void setupTray() {
        if (!SystemTray.isSupported()) {
            System.err.println("System Tray is not supported on this environment. Notifications will be console-only.");
            return;
        }
        try {
            SystemTray tray = SystemTray.getSystemTray();
            Image img = createSimpleIcon();
            trayIcon = new TrayIcon(img, "Clipboard Monitor");
            trayIcon.setImageAutoSize(true);
            trayIcon.setToolTip("Clipboard Monitor - Watching for sensitive content");
            tray.add(trayIcon);
        } catch (AWTException | HeadlessException | SecurityException ex) {
            System.err.println("Tray initialization failed: " + ex.getMessage());
            trayIcon = null;
        }
    }

    private static void sendTrayNotification(String title, String text) {
        if (trayIcon != null) {
            try {
                trayIcon.displayMessage(title, text, TrayIcon.MessageType.WARNING);
            } catch (Exception ignore) { /* best-effort */ }
        } else {
            System.out.println("ALERT: " + title + " -> " + text);
        }
    }

    /**
     * Core function to delete the copied content by replacing it with an empty string.
     */
    private static void clearClipboard(Clipboard clipboard) {
        try {
            StringSelection empty = new StringSelection("");
            clipboard.setContents(empty, null);
            sendTrayNotification("Clipboard Cleared", "Sensitive content was instantly removed.");
        } catch (IllegalStateException ise) {
            System.err.println("Failed to clear clipboard (busy): " + ise.getMessage());
        }
    }

    // --- MASKING LOGIC ---
    private static String maskForType(String typeKey, String value) {
        if (value == null || value.isEmpty()) return "";
        // Clean up prefixes (like "password: ") for cleaner masking
        String cleanValue = value.replaceAll("(?i)(password|pass|api[_-]?key|ifsc)[:=]\\s*", "").trim();
        
        switch (typeKey) {
            case "CREDIT_CARD", "ACCOUNT_PLACEHOLDER" -> {
                // Keep last 4 digits 
                return maskDigits(cleanValue, 0, '*', 4);
            }
            case "AADHAAR" -> {
                // Format as "**** **** 1234"
                String digits = cleanValue.replaceAll("\\s+", "");
                if (digits.length() >= 4) {
                    return "**** **** " + digits.substring(digits.length() - 4);
                } else {
                    return "****";
                }
            }
            case "IFSC" -> {
                // show first 4 letters + '****' + last 3 chars
                if (cleanValue.length() > 7) {
                    return cleanValue.substring(0, 4) + "****" + cleanValue.substring(cleanValue.length() - 3);
                } else {
                    return "****" + cleanValue.substring(Math.max(0, cleanValue.length()-3));
                }
            }
            case "PASSPORT" -> {
                // show first letter + '*****' + last 2
                if (cleanValue.length() >= 3) {
                    return cleanValue.charAt(0) + "*****" + cleanValue.substring(cleanValue.length()-2);
                } else {
                    return "*****";
                }
            }
            case "PASSWORD", "API_KEY" -> {
                // Fully mask high-risk secrets for the log
                return "********(fully masked)";
            }
            case "EMAIL" -> {
                // mask email username part partially: s*****@domain.tld
                int at = cleanValue.indexOf('@');
                if (at > 1) {
                    String name = cleanValue.substring(0, at);
                    String domain = cleanValue.substring(at);
                    String m = name.charAt(0) + "*****";
                    return m + domain;
                } else {
                    return "*****" + cleanValue.substring(Math.max(0, at));
                }
            }
            default -> {
                return "****";
            }
        }
    }

    /**
     * Generic mask helper for numeric strings, keeping digits on the right.
     */
    private static String maskDigits(String s, int keepLeft, char maskChar, int keepRight) {
        String raw = s.replaceAll("\\D+", ""); // Remove all non-digits
        int len = raw.length();
        if (len == 0) return "";
        
        keepLeft = Math.min(keepLeft, len);
        keepRight = Math.min(keepRight, len - keepLeft);

        String right = raw.substring(len - keepRight);
        
        StringBuilder mid = new StringBuilder();
        int maskLength = len - keepLeft - keepRight;
        for (int i = 0; i < maskLength; i++) {
            // Add a space after every 4th mask char for readability
            if (i > 0 && i % 4 == 0) mid.append(' ');
            mid.append(maskChar);
        }
        
        StringBuilder result = new StringBuilder();
        // Since we ignore keepLeft (set to 0 for financial data), we just append the mask and the unmasked right side.
        result.append(mid.toString());
        if (keepRight > 0 && !mid.isEmpty()) result.append(' ');
        if (keepRight > 0) result.append(right);
        
        return result.toString().trim();
    }

    private static void logToFile(String label, String severity, String maskedData) {
        try (FileWriter fw = new FileWriter(LOG_FILE, true)) {
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            fw.write("[" + timestamp + "] " + severity + " - " + label + " - " + maskedData + System.lineSeparator());
            fw.flush();
        } catch (IOException e) {
            System.err.println("Failed to write log: " + e.getMessage());
        }
    }
}