package com.adshield.mobile.ui;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.CheckBox;
import android.widget.ListView;
import android.widget.TextView;

import com.adshield.mobile.R;
import com.adshield.mobile.data.AdShieldPrefs;
import com.adshield.mobile.data.StatsRepository;
import com.adshield.mobile.vpn.AdShieldVpnService;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Lets the user exclude specific installed apps (e.g. banking/UPI) from local VPN DNS filtering.
 */
public final class AppBypassActivity extends Activity {

    private static final class AppItem {
        final String label;
        final String packageName;

        AppItem(String label, String packageName) {
            this.label = label;
            this.packageName = packageName;
        }
    }

    private AdShieldPrefs prefs;
    private StatsRepository stats;
    private List<AppItem> apps = new ArrayList<>();
    private boolean bypassChanged = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_app_bypass);

        prefs = new AdShieldPrefs(this);
        stats = StatsRepository.getInstance(this);

        loadLaunchableApps();

        ListView listApps = findViewById(R.id.listApps);
        AppAdapter adapter = new AppAdapter();
        listApps.setAdapter(adapter);
        listApps.setOnItemClickListener((parent, view, position, id) -> {
            AppItem item = apps.get(position);
            boolean currentlyBypassed = prefs.getBypassedPackages().contains(item.packageName);
            prefs.setPackageBypassed(item.packageName, !currentlyBypassed);
            bypassChanged = true;
            adapter.notifyDataSetChanged();
        });
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (bypassChanged && stats.isVpnRunning()) {
            bypassChanged = false;
            Intent intent = new Intent(this, AdShieldVpnService.class);
            intent.setAction(AdShieldVpnService.ACTION_RESTART);
            startService(intent);
        }
    }

    private void loadLaunchableApps() {
        PackageManager pm = getPackageManager();
        Intent launcherIntent = new Intent(Intent.ACTION_MAIN);
        launcherIntent.addCategory(Intent.CATEGORY_LAUNCHER);

        List<ResolveInfo> resolved = pm.queryIntentActivities(launcherIntent, 0);
        Map<String, AppItem> unique = new HashMap<>();
        String selfPkg = getPackageName();
        for (ResolveInfo info : resolved) {
            String pkg = info.activityInfo.packageName;
            if (selfPkg.equals(pkg) || unique.containsKey(pkg)) {
                continue;
            }
            String label = info.loadLabel(pm).toString();
            unique.put(pkg, new AppItem(label, pkg));
        }

        apps = new ArrayList<>(unique.values());
        Collections.sort(apps, Comparator.comparing(a -> a.label.toLowerCase()));
    }

    private final class AppAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return apps.size();
        }

        @Override
        public AppItem getItem(int position) {
            return apps.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            View row = convertView;
            if (row == null) {
                row = LayoutInflater.from(AppBypassActivity.this)
                        .inflate(R.layout.item_app_bypass, parent, false);
            }
            AppItem item = apps.get(position);
            TextView tvName = row.findViewById(R.id.tvAppName);
            TextView tvPkg = row.findViewById(R.id.tvAppPackage);
            CheckBox cb = row.findViewById(R.id.cbBypass);

            Set<String> bypassed = prefs.getBypassedPackages();
            tvName.setText(item.label);
            tvPkg.setText(item.packageName);
            cb.setChecked(bypassed.contains(item.packageName));
            return row;
        }
    }
}
