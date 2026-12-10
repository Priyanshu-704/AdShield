package com.adshield.mobile.ui;

import android.Manifest;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.adshield.mobile.R;
import com.adshield.mobile.data.AdShieldPrefs;
import com.adshield.mobile.data.StatsRepository;
import com.adshield.mobile.vpn.AdShieldVpnService;

/**
 * Primary dashboard for toggling system-wide local VPN protection and inspecting live DNS stats.
 */
public final class MainActivity extends Activity {

    private static final int REQ_VPN_CONSENT = 1001;
    private static final int REQ_NOTIFICATION_PERM = 1002;

    private static final String[] UPSTREAM_LABELS = {
            "Auto (Device / Network DNS + Fallback)",
            "Cloudflare (1.1.1.1)",
            "Quad9 Security (9.9.9.9)",
            "Google Public DNS (8.8.8.8)",
            "AdGuard DNS (94.140.14.14)"
    };
    private static final String[] UPSTREAM_IPS = {
            AdShieldPrefs.UPSTREAM_AUTO,
            "1.1.1.1",
            "9.9.9.9",
            "8.8.8.8",
            "94.140.14.14"
    };

    private static final String[] BLOCK_MODE_LABELS = {
            "Null IP (0.0.0.0 / ::)",
            "NXDOMAIN (Domain Not Found)"
    };
    private static final String[] BLOCK_MODE_VALUES = {
            AdShieldPrefs.BLOCK_MODE_NULL_IP,
            AdShieldPrefs.BLOCK_MODE_NXDOMAIN
    };

    private AdShieldPrefs prefs;
    private StatsRepository stats;

    private TextView tvStatusPill;
    private TextView tvBlockedToday;
    private TextView tvTotalBlocked;
    private TextView tvTotalQueries;
    private TextView tvActiveRules;
    private TextView tvPrivateDnsWarning;
    private Button btnToggleShield;
    private Spinner spinnerUpstreamDns;
    private Spinner spinnerBlockMode;
    private Switch switchAutoStart;

    private boolean initializingSpinners = true;

    private final BroadcastReceiver stateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            refreshUi();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        prefs = new AdShieldPrefs(this);
        stats = StatsRepository.getInstance(this);

        tvStatusPill = findViewById(R.id.tvStatusPill);
        tvBlockedToday = findViewById(R.id.tvBlockedToday);
        tvTotalBlocked = findViewById(R.id.tvTotalBlocked);
        tvTotalQueries = findViewById(R.id.tvTotalQueries);
        tvActiveRules = findViewById(R.id.tvActiveRules);
        tvPrivateDnsWarning = findViewById(R.id.tvPrivateDnsWarning);
        btnToggleShield = findViewById(R.id.btnToggleShield);
        spinnerUpstreamDns = findViewById(R.id.spinnerUpstreamDns);
        spinnerBlockMode = findViewById(R.id.spinnerBlockMode);
        switchAutoStart = findViewById(R.id.switchAutoStart);

        Button btnOpenRules = findViewById(R.id.btnOpenRules);
        Button btnOpenAppBypass = findViewById(R.id.btnOpenAppBypass);

        btnToggleShield.setOnClickListener(v -> toggleProtection());
        btnOpenRules.setOnClickListener(v -> startActivity(new Intent(this, RulesActivity.class)));
        btnOpenAppBypass.setOnClickListener(v -> startActivity(new Intent(this, AppBypassActivity.class)));

        setupSpinnersAndSwitches();
        requestNotificationPermissionIfNeeded();
    }

    @Override
    protected void onStart() {
        super.onStart();
        IntentFilter filter = new IntentFilter(AdShieldVpnService.BROADCAST_STATE_CHANGED);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(stateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(stateReceiver, filter);
        }
        refreshUi();
    }

    @Override
    protected void onStop() {
        super.onStop();
        unregisterReceiver(stateReceiver);
    }

    private void setupSpinnersAndSwitches() {
        initializingSpinners = true;

        ArrayAdapter<String> dnsAdapter = new ArrayAdapter<>(
                this,
                android.R.layout.simple_spinner_item,
                UPSTREAM_LABELS
        );
        dnsAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinnerUpstreamDns.setAdapter(dnsAdapter);
        spinnerUpstreamDns.setSelection(indexOf(UPSTREAM_IPS, prefs.getUpstreamDns()));
        spinnerUpstreamDns.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (initializingSpinners) {
                    return;
                }
                prefs.setUpstreamDns(UPSTREAM_IPS[position]);
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });

        ArrayAdapter<String> modeAdapter = new ArrayAdapter<>(
                this,
                android.R.layout.simple_spinner_item,
                BLOCK_MODE_LABELS
        );
        modeAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinnerBlockMode.setAdapter(modeAdapter);
        spinnerBlockMode.setSelection(indexOf(BLOCK_MODE_VALUES, prefs.getBlockMode()));
        spinnerBlockMode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (initializingSpinners) {
                    return;
                }
                prefs.setBlockMode(BLOCK_MODE_VALUES[position]);
                if (stats.isVpnRunning()) {
                    sendServiceAction(AdShieldVpnService.ACTION_RESTART);
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });

        switchAutoStart.setChecked(prefs.isAutoStartOnBoot());
        switchAutoStart.setOnCheckedChangeListener((buttonView, isChecked) ->
                prefs.setAutoStartOnBoot(isChecked));

        spinnerBlockMode.post(() -> initializingSpinners = false);
    }

    private void toggleProtection() {
        if (stats.isVpnRunning()) {
            sendServiceAction(AdShieldVpnService.ACTION_STOP);
            return;
        }
        Intent prepareIntent = VpnService.prepare(this);
        if (prepareIntent != null) {
            startActivityForResult(prepareIntent, REQ_VPN_CONSENT);
        } else {
            sendServiceAction(AdShieldVpnService.ACTION_START);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_CONSENT) {
            if (resultCode == RESULT_OK) {
                sendServiceAction(AdShieldVpnService.ACTION_START);
            } else {
                Toast.makeText(this, R.string.vpn_permission_denied, Toast.LENGTH_LONG).show();
            }
        }
    }

    private void sendServiceAction(String action) {
        Intent intent = new Intent(this, AdShieldVpnService.class);
        intent.setAction(action);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !AdShieldVpnService.ACTION_STOP.equals(action)) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    private void refreshUi() {
        boolean active = stats.isVpnRunning();
        tvStatusPill.setText(active ? R.string.status_protected : R.string.status_paused);
        tvStatusPill.setBackgroundResource(
                active ? R.drawable.bg_pill_active : R.drawable.bg_pill_inactive
        );
        btnToggleShield.setText(active ? R.string.btn_disable_shield : R.string.btn_enable_shield);

        tvBlockedToday.setText(String.valueOf(stats.getTodayBlocked()));
        tvTotalBlocked.setText(String.valueOf(stats.getTotalBlocked()));
        tvTotalQueries.setText(String.valueOf(stats.getTotalQueries()));
        tvActiveRules.setText(String.valueOf(stats.getActiveRuleCount()));
        updatePrivateDnsWarning();
    }

    private void updatePrivateDnsWarning() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            tvPrivateDnsWarning.setVisibility(View.GONE);
            return;
        }
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) {
            tvPrivateDnsWarning.setVisibility(View.GONE);
            return;
        }
        String strictHost = null;
        for (Network net : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                continue;
            }
            LinkProperties lp = cm.getLinkProperties(net);
            if (lp != null && lp.isPrivateDnsActive() && lp.getPrivateDnsServerName() != null) {
                strictHost = lp.getPrivateDnsServerName();
                break;
            }
        }
        if (strictHost != null) {
            tvPrivateDnsWarning.setText(getString(R.string.warning_strict_private_dns, strictHost));
            tvPrivateDnsWarning.setVisibility(View.VISIBLE);
        } else {
            tvPrivateDnsWarning.setVisibility(View.GONE);
        }
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(
                        new String[]{Manifest.permission.POST_NOTIFICATIONS},
                        REQ_NOTIFICATION_PERM
                );
            }
        }
    }

    private static int indexOf(String[] array, String target) {
        for (int i = 0; i < array.length; i++) {
            if (array[i].equals(target)) {
                return i;
            }
        }
        return 0;
    }
}
