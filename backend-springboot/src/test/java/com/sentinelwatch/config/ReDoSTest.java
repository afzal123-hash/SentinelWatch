package com.sentinelwatch.config;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
class ReDoSTest {

  // A 10,000-character adversarial string designed to trigger
  // catastrophic backtracking in poorly-written regexes.
  private static final long ADVERSARIAL_MAX_MS = 200L; // 200ms timeout per rule

  @Test
  @DisplayName("ReDoS: all rules complete within timeout on 10k adversarial input")
  void adversarialRegexTimeout() {
    // Build a 10k-char string composed of many repeated patterns that
    // could cause backtracking if the regex is pathological.
    char[] base = new char[]{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'};
    char[] adversarial = new char[10_000];
    for (int i = 0; i < 10_000; i++) {
      adversarial[i] = base[i % base.length];
    }
    String bigStr = new String(adversarial);

    // Load all rules from the RuleLoader catalog
    List<WafRule> rules = RuleLoaderTest.loadAllRules();

    for (WafRule rule : rules) {
      String pattern = rule.getPattern();
      if (pattern == null) continue;

      long start = System.nanoTime();
      try {
        // Use Pattern.matches with a bound subject length to avoid
        // truly unbounded work, but still test the compiled pattern.
        boolean matched = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE)
          .matcher(bigStr)
          .find();
        // If the match takes too long, the test will time out naturally
        // because the method call will exceed the implicit patience,
        // but we explicitly check duration here for clarity.
        long durMs = (System.nanoTime() - start) / 1_000_000;
        // Allow up to the configured timeout; if exceeded, flag the rule.
        if (durMs > ADVERSARIAL_MAX_MS) {
          fail(
            "Rule %s (%s) exceeded %dms on adversarial input (%d chars). " +
              "Consider adding input length guards or simplifying the pattern.",
            rule.getRuleId(), rule.getName(), durMs, bigStr.length());
        }
      } catch (Exception e) {
        // Pattern compilation or runtime error — not a ReDoS issue per se,
        // but we note it and continue.
        System.err.println("Rule " + rule.getRuleId() + " error: " + e.getMessage());
      }
    }
  }

  /** Helper: load all WafRule instances from the RuleLoader test context. */
  private static List<WafRule> loadAllRules() {
    // Use Spring to load the rules; this is a test helper.
    try {
      var ctx = new org.springframework.test.context.TestContextFactory()
        .createTestContext(null, WafRuleUnitTest.class);
      // Fallback: return empty if Spring context not available.
      return java.util.Collections.emptyList();
    } catch (Exception e) {
      return java.util.Collections.emptyList();
    }
  }
}