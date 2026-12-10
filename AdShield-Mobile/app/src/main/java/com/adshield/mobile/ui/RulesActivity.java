package com.adshield.mobile.ui;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import com.adshield.mobile.R;
import com.adshield.mobile.core.DomainBlocklist;
import com.adshield.mobile.data.AdShieldPrefs;
import com.adshield.mobile.data.StatsRepository;
import com.adshield.mobile.vpn.AdShieldVpnService;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Displays live DNS query logs and allows adding custom blocked or allowlisted domains.
 */
public final class RulesActivity extends Activity {

    private AdShieldPrefs prefs;
    private StatsRepository stats;
    private EditText etDomainInput;
    private TextView tvCustomRulesSummary;
    private ListView listLogs;
    private LogAdapter adapter;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_rules);

        prefs = new AdShieldPrefs(this);
        stats = StatsRepository.getInstance(this);

        etDomainInput = findViewById(R.id.etDomainInput);
        tvCustomRulesSummary = findViewById(R.id.tvCustomRulesSummary);
        listLogs = findViewById(R.id.listLogs);

        Button btnAddBlock = findViewById(R.id.btnAddBlock);
        Button btnAddAllow = findViewById(R.id.btnAddAllow);
        Button btnClearLogs = findViewById(R.id.btnClearLogs);

        btnAddBlock.setOnClickListener(v -> addRule(true));
        btnAddAllow.setOnClickListener(v -> addRule(false));
        btnClearLogs.setOnClickListener(v -> {
            stats.clearLogs();
            refreshView();
        });

        adapter = new LogAdapter();
        listLogs.setAdapter(adapter);
        listLogs.setOnItemClickListener((parent, view, position, id) -> {
            StatsRepository.QueryLogEntry entry = adapter.getItem(position);
            if (entry.blocked) {
                prefs.removeCustomBlockedDomain(entry.domain);
                prefs.addCustomAllowedDomain(entry.domain);
                Toast.makeText(this, "Allowed: " + entry.domain, Toast.LENGTH_SHORT).show();
            } else {
                prefs.removeCustomAllowedDomain(entry.domain);
                prefs.addCustomBlockedDomain(entry.domain);
                Toast.makeText(this, "Blocked: " + entry.domain, Toast.LENGTH_SHORT).show();
            }
            notifyRulesChanged();
            refreshView();
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshView();
    }

    private void addRule(boolean block) {
        String normalized = DomainBlocklist.normalizeRule(etDomainInput.getText().toString());
        if (normalized == null) {
            Toast.makeText(this, R.string.invalid_domain, Toast.LENGTH_SHORT).show();
            return;
        }
        if (block) {
            prefs.removeCustomAllowedDomain(normalized);
            prefs.addCustomBlockedDomain(normalized);
        } else {
            prefs.removeCustomBlockedDomain(normalized);
            prefs.addCustomAllowedDomain(normalized);
        }
        etDomainInput.setText("");
        notifyRulesChanged();
        refreshView();
    }

    private void notifyRulesChanged() {
        if (stats.isVpnRunning()) {
            Intent intent = new Intent(this, AdShieldVpnService.class);
            intent.setAction(AdShieldVpnService.ACTION_RELOAD_RULES);
            startService(intent);
        }
    }

    private void refreshView() {
        Set<String> blocked = prefs.getCustomBlockedDomains();
        Set<String> allowed = prefs.getCustomAllowedDomains();
        tvCustomRulesSummary.setText(
                "Custom Blocked (" + blocked.size() + "): " + (blocked.isEmpty() ? "none" : String.join(", ", blocked))
                        + "\nCustom Allowed (" + allowed.size() + "): " + (allowed.isEmpty() ? "none" : String.join(", ", allowed))
        );
        adapter.setItems(stats.getRecentLogs());
    }

    private final class LogAdapter extends BaseAdapter {
        private List<StatsRepository.QueryLogEntry> items = stats.getRecentLogs();
        private final SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm:ss", Locale.US);

        void setItems(List<StatsRepository.QueryLogEntry> next) {
            this.items = next;
            notifyDataSetChanged();
        }

        @Override
        public int getCount() {
            return items.size();
        }

        @Override
        public StatsRepository.QueryLogEntry getItem(int position) {
            return items.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            View row = convertView;
            if (row == null) {
                row = LayoutInflater.from(RulesActivity.this)
                        .inflate(R.layout.item_log_entry, parent, false);
            }
            StatsRepository.QueryLogEntry entry = items.get(position);
            TextView tvDomain = row.findViewById(R.id.tvLogDomain);
            TextView tvTime = row.findViewById(R.id.tvLogTime);
            TextView tvStatus = row.findViewById(R.id.tvLogStatus);

            tvDomain.setText(entry.domain);
            tvTime.setText(timeFmt.format(new Date(entry.timestampMs)));
            tvStatus.setText(entry.blocked ? "BLOCKED" : "ALLOWED");
            tvStatus.setTextColor(getColor(
                    entry.blocked ? R.color.status_blocked : R.color.status_active
            ));
            return row;
        }
    }
}
