package com.adshield.mobile.vpn;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;

import com.adshield.mobile.data.AdShieldPrefs;

/**
 * Optionally restarts AdShield VPN protection after device boot if VPN consent was already granted.
 */
public final class BootReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        AdShieldPrefs prefs = new AdShieldPrefs(context);
        if (!prefs.isAutoStartOnBoot()) {
            return;
        }
        if (VpnService.prepare(context) != null) {
            // User consent has not been granted or was revoked
            return;
        }

        Intent serviceIntent = new Intent(context, AdShieldVpnService.class);
        serviceIntent.setAction(AdShieldVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(serviceIntent);
        } else {
            context.startService(serviceIntent);
        }
    }
}
