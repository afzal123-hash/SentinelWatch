package com.sentinelwatch.config;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
class WafRuleUnitTest {

    @Test
    @DisplayName("Rule 942100: SQLi tautology matches malicious, misses benign")
    void rule942100() {
        // The rule is loaded from rules.yaml; we test the pattern directly.
        String pattern = "(?i)union\\s+select|select\\s+[^\\n\\r]{0,512}\\sfrom|or\\s+[\\'\"?]?1[\\'\"?]?\\s*=\\s*[\\'\"?]?1|and\\s+[\\'\"?]?1[\\'\"?]?\\s*=\\s*[\\'\"?]?1|\\'\\s*or\\s*";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        // Malicious: classic SQLi tautology
        assertTrue(p.matcher("admin' OR 1=1--").find(), "Should match OR 1=1 tautology");

        // Benign: legitimate query with "OR" in a non-SQLI context
        assertFalse(p.matcher("SELECT id, name FROM products WHERE category = 'electronics'").find(),
          "Should not match benign product query");
    }

    @Test
    @DisplayName("Rule 941100: XSS script tag matches malicious, misses benign")
    void rule941100() {
        String pattern = "(?i)<script[^>]*>|javascript:|data:text/html";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("<script>alert(1)</script>").find(), "Should match script tag");
        assertFalse(p.matcher("Great product! <product>widget</product>").find(),
          "Should not match benign product tag");
    }

    @Test
    @DisplayName("Rule 930100: Path traversal matches malicious, misses benign")
    void rule930100() {
        String pattern = "(?i)(\\.\\./|\\.\\.\\\\|%2e%2e%2f|%2e%2e\\/)";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("../../../../etc/passwd").find(), "Should match traversal");
        assertFalse(p.matcher("SELECT * FROM products WHERE id = 1").find(),
          "Should not match benign query");
    }

    @Test
    @DisplayName("Rule 932110: Command injection matches malicious, misses benign")
    void rule932110() {
        String pattern = "(?i);\\s*(cat|ls|whoami|id|pwd|curl|wget|nc|bash|sh)\\b|\\|\\s*(cat|whoami|id|bash)|\\$(whoami)|`whoami'";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("; cat /etc/passwd").find(), "Should match command injection");
        assertFalse(p.matcher("Please select a item from the list.").find(),
          "Should not match benign text");
    }

    @Test
    @DisplayName("Rule 933210: Web shell matches malicious, misses benign")
    void rule933210() {
        String pattern = "(?i)c99\\.php|r57\\.php|b374k|wso\\.php|alfa\\.php|shell\\.php|cmd\\.php|webshell|backdoor\\.php";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("c99.php").find(), "Should match known web shell");
        assertFalse(p.matcher("configuration.php").find(),
          "Should not match benign config filename");
    }

    @Test
    @DisplayName("Rule 934100: SSRF internal URL matches malicious, misses benign")
    void rule934100() {
        String pattern = "(?i)https?://(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0])\\.)|0\\.0\\.0\\.0|localhost|metadata\\.google|169\\.254";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("http://169.254.169.254/metadata").find(), "Should match IMDS metadata");
        assertFalse(p.matcher("https://api.example.com/users").find(),
          "Should not match benign API call");
    }

    @Test
    @DisplayName("Rule 933100: CRLF matches malicious, misses benign")
    void rule933100() {
        String pattern = "(?i)%0d%0a|\\r\\n|\\r|\\n";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("hello%0d%0aworld").find(), "Should match CRLF injection");
        assertFalse(p.matcher("Line 1\\nLine 2").find(),
          "Should not match benign newline in plain text (note: java string \\n is actual newline)");
    }

    @Test
    @DisplayName("Rule 935100: LDAP injection matches malicious, misses benign")
    void rule935100() {
        String pattern = "(?i)\\\\*\\)\\s*(\\\\(|\\\\))|\\|\\s*\\(objectclass|\\|\\s*uid\\s*=\\s*\\*";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("*(|(objectClass=*)").find(), "Should match LDAP filter injection");
        assertFalse(p.matcher("SELECT * FROM users WHERE active = 1").find(),
          "Should not match benign query");
    }

    @Test
    @DisplayName("Rule 933200: File upload executable extension matches malicious, misses benign")
    void rule933200() {
        String pattern = "(?i)\\.[a-z0-9]{2,6}(\\.[a-z0-9]{1,6}){1,}\\s*$|\\.(php[0-9]?|phtml|asp|aspx|jsp|cgi|pl|py|sh|exe|jar|war|msi|dll)\\s*$";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("shell.php").find(), "Should match executable extension");
        assertFalse(p.matcher("document.pdf").find(),
          "Should not match benign PDF");
    }

    @Test
    @DisplayName("Rule 932130: RCE reverse shell matches malicious, misses benign")
    void rule932130() {
        String pattern = "(?i)/bin/(sh|bash)|powershell\\.exe|nc\\s+-e";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("/bin/bash").find(), "Should match reverse shell");
        assertFalse(p.matcher("echo Hello World").find(),
          "Should not match benign echo");
    }

    @Test
    @DisplayName("Rule 913100: Scanner user-agent matches malicious, misses benign")
    void rule913100() {
        String pattern = "(?i)sqlmap|nikto|nmap|gobuster|dirbuster|wpscan|nuclei|acunetix|masscan|zgrab|dirsearch|ffuf|hydra|metasploit|nessus|burpsuite|owasp|zap|shodan|censys|fofa|gophish|jaeger|whatweb|fimap";
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);

        assertTrue(p.matcher("sqlmap/1.6#stable (https://sqlmap.org)").find(), "Should match sqlmap UA");
        assertFalse(p.matcher("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").find(),
          "Should not match benign browser UA");
    }
}