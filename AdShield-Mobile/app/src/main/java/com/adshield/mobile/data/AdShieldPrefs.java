package com.adshield.mobile.data;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Persists AdShield Mobile configuration: upstream DNS, custom rules, bypassed apps, and boot settings.
 */
public final class AdShieldPrefs {

    private static final String PREF_NAME = "adshield_mobile_prefs";
    private static final String KEY_UPSTREAM_DNS = "upstream_dns";
    private static final String KEY_CUSTOM_BLOCKED = "custom_blocked";
    private static final String KEY_CUSTOM_ALLOWED = "custom_allowed";
    private static final String KEY_BYPASSED_APPS = "bypassed_apps";
    private static final String KEY_AUTO_START = "auto_start_on_boot";
    private static final String KEY_BLOCK_MODE = "block_mode";

    public static final String UPSTREAM_AUTO = "auto";
    public static final String DEFAULT_UPSTREAM_DNS = UPSTREAM_AUTO;
    public static final String BLOCK_MODE_NULL_IP = "NULL_IP";
    public static final String BLOCK_MODE_NXDOMAIN = "NXDOMAIN";

    private final SharedPreferences prefs;

    public AdShieldPrefs(Context context) {
        this.prefs = context.getApplicationContext()
                .getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
    }

    public String getUpstreamDns() {
        return prefs.getString(KEY_UPSTREAM_DNS, DEFAULT_UPSTREAM_DNS);
    }

    public void setUpstreamDns(String ip) {
        prefs.edit().putString(KEY_UPSTREAM_DNS, ip).apply();
    }

    public String getBlockMode() {
        return prefs.getString(KEY_BLOCK_MODE, BLOCK_MODE_NULL_IP);
    }

    public void setBlockMode(String mode) {
        prefs.edit().putString(KEY_BLOCK_MODE, mode).apply();
    }

    public boolean isAutoStartOnBoot() {
        return prefs.getBoolean(KEY_AUTO_START, false);
    }

    public void setAutoStartOnBoot(boolean enabled) {
        prefs.edit().putBoolean(KEY_AUTO_START, enabled).apply();
    }

    public Set<String> getCustomBlockedDomains() {
        return new HashSet<>(prefs.getStringSet(KEY_CUSTOM_BLOCKED, Collections.emptySet()));
    }

    public void addCustomBlockedDomain(String domain) {
        Set<String> next = getCustomBlockedDomains();
        next.add(domain);
        prefs.edit().putStringSet(KEY_CUSTOM_BLOCKED, next).apply();
    }

    public void removeCustomBlockedDomain(String domain) {
        Set<String> next = getCustomBlockedDomains();
        next.remove(domain);
        prefs.edit().putStringSet(KEY_CUSTOM_BLOCKED, next).apply();
    }

    public Set<String> getCustomAllowedDomains() {
        return new HashSet<>(prefs.getStringSet(KEY_CUSTOM_ALLOWED, Collections.emptySet()));
    }

    public void addCustomAllowedDomain(String domain) {
        Set<String> next = getCustomAllowedDomains();
        next.add(domain);
        prefs.edit().putStringSet(KEY_CUSTOM_ALLOWED, next).apply();
    }

    public void removeCustomAllowedDomain(String domain) {
        Set<String> next = getCustomAllowedDomains();
        next.remove(domain);
        prefs.edit().putStringSet(KEY_CUSTOM_ALLOWED, next).apply();
    }

    public Set<String> getBypassedPackages() {
        return new HashSet<>(prefs.getStringSet(KEY_BYPASSED_APPS, Collections.emptySet()));
    }

    public void setPackageBypassed(String packageName, boolean bypassed) {
        Set<String> next = getBypassedPackages();
        if (bypassed) {
            next.add(packageName);
        } else {
            next.remove(packageName);
        }
        prefs.edit().putStringSet(KEY_BYPASSED_APPS, next).apply();
    }
}
