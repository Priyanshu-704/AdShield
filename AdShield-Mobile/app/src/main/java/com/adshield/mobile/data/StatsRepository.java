package com.adshield.mobile.data;

import android.content.Context;
import android.content.SharedPreferences;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe singleton repository tracking VPN state, DNS counters, and recent query logs.
 */
public final class StatsRepository {

    public static final class QueryLogEntry {
        public final String domain;
        public final boolean blocked;
        public final long timestampMs;

        public QueryLogEntry(String domain, boolean blocked, long timestampMs) {
            this.domain = domain;
            this.blocked = blocked;
            this.timestampMs = timestampMs;
        }
    }

    private static final String PREF_STATS = "adshield_mobile_stats";
    private static final String KEY_TOTAL_BLOCKED = "total_blocked";
    private static final String KEY_TOTAL_QUERIES = "total_queries";
    private static final String KEY_TODAY_DATE = "today_date";
    private static final String KEY_TODAY_BLOCKED = "today_blocked";
    private static final int MAX_LOG_ENTRIES = 120;

    private static volatile StatsRepository instance;

    private final SharedPreferences prefs;
    private final AtomicBoolean vpnRunning = new AtomicBoolean(false);
    private final AtomicInteger activeRuleCount = new AtomicInteger(0);
    private final AtomicLong totalBlocked = new AtomicLong(0);
    private final AtomicLong totalQueries = new AtomicLong(0);
    private final AtomicLong todayBlocked = new AtomicLong(0);
    private final Deque<QueryLogEntry> recentLogs = new ArrayDeque<>(MAX_LOG_ENTRIES);
    private volatile String currentDayKey;

    private StatsRepository(Context context) {
        this.prefs = context.getApplicationContext()
                .getSharedPreferences(PREF_STATS, Context.MODE_PRIVATE);
        this.totalBlocked.set(prefs.getLong(KEY_TOTAL_BLOCKED, 0));
        this.totalQueries.set(prefs.getLong(KEY_TOTAL_QUERIES, 0));
        this.currentDayKey = todayKey();
        String savedDay = prefs.getString(KEY_TODAY_DATE, "");
        if (currentDayKey.equals(savedDay)) {
            this.todayBlocked.set(prefs.getLong(KEY_TODAY_BLOCKED, 0));
        } else {
            this.todayBlocked.set(0);
        }
    }

    public static StatsRepository getInstance(Context context) {
        if (instance == null) {
            synchronized (StatsRepository.class) {
                if (instance == null) {
                    instance = new StatsRepository(context);
                }
            }
        }
        return instance;
    }

    public void setVpnRunning(boolean running) {
        vpnRunning.set(running);
    }

    public boolean isVpnRunning() {
        return vpnRunning.get();
    }

    public void setActiveRuleCount(int count) {
        activeRuleCount.set(count);
    }

    public int getActiveRuleCount() {
        return activeRuleCount.get();
    }

    public void recordQuery(String domain, boolean blocked) {
        String today = todayKey();
        if (!today.equals(currentDayKey)) {
            synchronized (this) {
                if (!today.equals(currentDayKey)) {
                    currentDayKey = today;
                    todayBlocked.set(0);
                }
            }
        }

        long queries = totalQueries.incrementAndGet();
        long blockedAll = totalBlocked.get();
        long blockedDay = todayBlocked.get();
        if (blocked) {
            blockedAll = totalBlocked.incrementAndGet();
            blockedDay = todayBlocked.incrementAndGet();
        }

        synchronized (recentLogs) {
            if (recentLogs.size() >= MAX_LOG_ENTRIES) {
                recentLogs.removeLast();
            }
            recentLogs.addFirst(new QueryLogEntry(domain, blocked, System.currentTimeMillis()));
        }

        // Persist periodically or immediately on block events without blocking packet flow
        if (blocked || queries % 20 == 0) {
            prefs.edit()
                    .putLong(KEY_TOTAL_QUERIES, queries)
                    .putLong(KEY_TOTAL_BLOCKED, blockedAll)
                    .putString(KEY_TODAY_DATE, currentDayKey)
                    .putLong(KEY_TODAY_BLOCKED, blockedDay)
                    .apply();
        }
    }

    public long getTotalBlocked() {
        return totalBlocked.get();
    }

    public long getTotalQueries() {
        return totalQueries.get();
    }

    public long getTodayBlocked() {
        return todayBlocked.get();
    }

    public List<QueryLogEntry> getRecentLogs() {
        synchronized (recentLogs) {
            return new ArrayList<>(recentLogs);
        }
    }

    public void clearLogs() {
        synchronized (recentLogs) {
            recentLogs.clear();
        }
    }

    private static String todayKey() {
        return new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
    }
}
