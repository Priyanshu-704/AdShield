package com.adshield.mobile.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Fast thread-safe domain blocklist with parent-domain suffix matching and allowlist overrides.
 *
 * <p>Matching is O(number of labels) per lookup using immutable snapshot sets so the VPN packet
 * thread never blocks on rule updates.
 */
public final class DomainBlocklist {

    private static final class Snapshot {
        final Set<String> blocked;
        final Set<String> allowed;

        Snapshot(Set<String> blocked, Set<String> allowed) {
            this.blocked = blocked;
            this.allowed = allowed;
        }
    }

    private volatile Snapshot snapshot = new Snapshot(Collections.emptySet(), Collections.emptySet());

    public void load(
            InputStream builtInStream,
            Collection<String> customBlocked,
            Collection<String> customAllowed
    ) throws IOException {
        Set<String> blocked = new HashSet<>();
        if (builtInStream != null) {
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(builtInStream, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String normalized = normalizeRule(line);
                    if (normalized != null) {
                        blocked.add(normalized);
                    }
                }
            }
        }
        if (customBlocked != null) {
            for (String item : customBlocked) {
                String normalized = normalizeRule(item);
                if (normalized != null) {
                    blocked.add(normalized);
                }
            }
        }

        Set<String> allowed = new HashSet<>();
        if (customAllowed != null) {
            for (String item : customAllowed) {
                String normalized = normalizeRule(item);
                if (normalized != null) {
                    allowed.add(normalized);
                }
            }
        }

        this.snapshot = new Snapshot(
                Collections.unmodifiableSet(blocked),
                Collections.unmodifiableSet(allowed)
        );
    }

    public void replaceRules(Collection<String> blockedDomains, Collection<String> allowedDomains) {
        Set<String> blocked = new HashSet<>();
        if (blockedDomains != null) {
            for (String domain : blockedDomains) {
                String normalized = normalizeRule(domain);
                if (normalized != null) {
                    blocked.add(normalized);
                }
            }
        }
        Set<String> allowed = new HashSet<>();
        if (allowedDomains != null) {
            for (String domain : allowedDomains) {
                String normalized = normalizeRule(domain);
                if (normalized != null) {
                    allowed.add(normalized);
                }
            }
        }
        this.snapshot = new Snapshot(
                Collections.unmodifiableSet(blocked),
                Collections.unmodifiableSet(allowed)
        );
    }

    /**
     * Returns {@code true} if the given domain or any of its parent domains is blocked
     * and not explicitly overridden by the allowlist.
     */
    public boolean isBlocked(String rawDomain) {
        String domain = normalizeDomain(rawDomain);
        if (domain == null || domain.isEmpty()) {
            return false;
        }
        Snapshot current = this.snapshot;
        if (matchesDomainOrParent(domain, current.allowed)) {
            return false;
        }
        return matchesDomainOrParent(domain, current.blocked);
    }

    public int getBlockedRuleCount() {
        return snapshot.blocked.size();
    }

    public int getAllowedRuleCount() {
        return snapshot.allowed.size();
    }

    private static boolean matchesDomainOrParent(String domain, Set<String> rules) {
        if (rules.isEmpty()) {
            return false;
        }
        String candidate = domain;
        while (true) {
            if (rules.contains(candidate)) {
                return true;
            }
            int dot = candidate.indexOf('.');
            if (dot < 0 || dot + 1 >= candidate.length()) {
                return false;
            }
            candidate = candidate.substring(dot + 1);
        }
    }

    /**
     * Normalizes hosts-file lines, AdBlock-style {@code ||domain^} rules, or plain domain strings.
     */
    public static String normalizeRule(String rawLine) {
        if (rawLine == null) {
            return null;
        }
        String line = rawLine.trim();
        if (line.isEmpty() || line.startsWith("#") || line.startsWith("!")) {
            return null;
        }

        // Strip inline comments
        int commentIdx = line.indexOf('#');
        if (commentIdx > 0) {
            line = line.substring(0, commentIdx).trim();
        }

        // Support hosts file syntax: "0.0.0.0 ads.example.com" or "127.0.0.1 ads.example.com"
        if (line.startsWith("0.0.0.0 ") || line.startsWith("127.0.0.1 ")
                || line.startsWith("0.0.0.0\t") || line.startsWith("127.0.0.1\t")) {
            String[] parts = line.split("\\s+");
            if (parts.length < 2) {
                return null;
            }
            line = parts[1];
        }

        // Strip AdBlock syntax markers
        if (line.startsWith("||")) {
            line = line.substring(2);
        } else if (line.startsWith("*.")) {
            line = line.substring(2);
        }
        if (line.endsWith("^")) {
            line = line.substring(0, line.length() - 1);
        }

        // Reject rules containing URL paths, ports, or wildcards that cannot be matched at DNS level
        if (line.contains("/") || line.contains("*") || line.contains(":")) {
            return null;
        }

        return normalizeDomain(line);
    }

    public static String normalizeDomain(String rawDomain) {
        if (rawDomain == null) {
            return null;
        }
        String cleaned = rawDomain.trim().toLowerCase(Locale.ROOT);
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        while (cleaned.endsWith(".")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        if (cleaned.isEmpty() || !cleaned.contains(".")) {
            return null;
        }
        return cleaned;
    }
}
