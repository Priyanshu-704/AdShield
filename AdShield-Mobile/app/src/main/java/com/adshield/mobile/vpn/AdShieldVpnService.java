package com.adshield.mobile.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.util.Log;

import com.adshield.mobile.R;
import com.adshield.mobile.core.DnsMessage;
import com.adshield.mobile.core.DomainBlocklist;
import com.adshield.mobile.core.PacketDnsProcessor;
import com.adshield.mobile.data.AdShieldPrefs;
import com.adshield.mobile.data.StatsRepository;
import com.adshield.mobile.ui.MainActivity;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Local on-device Android VpnService that intercepts DNS UDP/53 queries across apps,
 * immediately sinkholes ad/tracker domains, fast-resets Private DNS TCP/853 probes,
 * and forwards legitimate queries to the active physical network's DNS or public fallback DNS.
 */
public final class AdShieldVpnService extends VpnService {

    private static final String TAG = "AdShieldVpnService";
    private static final String CHANNEL_ID = "adshield_vpn_silent_v2";
    private static final int NOTIFICATION_ID = 4101;
    private static final int MAX_PACKET_SIZE = 32767;
    private static final int DNS_ATTEMPT_TIMEOUT_MS = 1800;
    private static final long UI_THROTTLE_MS = 1200L;

    public static final String ACTION_START = "com.adshield.mobile.action.START";
    public static final String ACTION_STOP = "com.adshield.mobile.action.STOP";
    public static final String ACTION_RELOAD_RULES = "com.adshield.mobile.action.RELOAD_RULES";
    public static final String ACTION_RESTART = "com.adshield.mobile.action.RESTART";
    public static final String BROADCAST_STATE_CHANGED = "com.adshield.mobile.STATE_CHANGED";

    private static final String VPN_LOCAL_IPV4 = "10.88.0.1";
    private static final String VPN_DNS_IPV4 = "10.88.0.2";
    private static final String VPN_LOCAL_IPV6 = "fd88::1";
    private static final String VPN_DNS_IPV6 = "fd88::2";

    private static final String[] PUBLIC_FALLBACK_DNS = {
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9"
    };

    private final DomainBlocklist blocklist = new DomainBlocklist();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final Object writeLock = new Object();
    private final AtomicLong lastUiNotifyMs = new AtomicLong(0);

    private volatile ParcelFileDescriptor tunInterface;
    private volatile FileOutputStream tunOut;
    private volatile Network activePhysicalNetwork;
    private volatile List<InetAddress> systemDnsServers = new ArrayList<>();

    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;
    private Thread packetLoopThread;
    private ExecutorService workerPool;
    private AdShieldPrefs prefs;
    private StatsRepository stats;

    @Override
    public void onCreate() {
        super.onCreate();
        prefs = new AdShieldPrefs(this);
        stats = StatsRepository.getInstance(this);
        connectivityManager = getSystemService(ConnectivityManager.class);
        createNotificationChannel();
        reloadRules();
        registerNetworkMonitor();
        refreshPhysicalNetworkInfo();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopVpn();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_RELOAD_RULES.equals(action)) {
            reloadRules();
            notifyUiStateChanged();
            return running.get() ? START_STICKY : START_NOT_STICKY;
        }
        if (ACTION_RESTART.equals(action)) {
            stopVpn();
            startVpn();
            return START_STICKY;
        }
        startVpn();
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        stopVpn();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        unregisterNetworkMonitor();
        stopVpn();
        super.onDestroy();
    }

    private void reloadRules() {
        try (InputStream assetStream = getAssets().open("blocklist.txt")) {
            blocklist.load(
                    assetStream,
                    prefs.getCustomBlockedDomains(),
                    prefs.getCustomAllowedDomains()
            );
            stats.setActiveRuleCount(blocklist.getBlockedRuleCount());
        } catch (IOException e) {
            Log.e(TAG, "Failed to load blocklist", e);
        }
    }

    private synchronized void startVpn() {
        if (running.get()) {
            return;
        }
        reloadRules();
        refreshPhysicalNetworkInfo();

        startForeground(NOTIFICATION_ID, buildNotification());

        ParcelFileDescriptor pfd = establishTun();
        if (pfd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null");
            stopForegroundCompat();
            stopSelf();
            return;
        }

        tunInterface = pfd;
        tunOut = new FileOutputStream(pfd.getFileDescriptor());
        workerPool = Executors.newFixedThreadPool(16);
        running.set(true);
        stats.setVpnRunning(true);
        notifyUiStateChanged();

        packetLoopThread = new Thread(this::runPacketLoop, "AdShield-VPN-Loop");
        packetLoopThread.start();
    }

    private synchronized void stopVpn() {
        running.set(false);
        stats.setVpnRunning(false);

        if (workerPool != null) {
            workerPool.shutdownNow();
            workerPool = null;
        }
        if (tunInterface != null) {
            try {
                tunInterface.close();
            } catch (IOException ignored) {
            }
            tunInterface = null;
        }
        tunOut = null;
        if (packetLoopThread != null) {
            packetLoopThread.interrupt();
            packetLoopThread = null;
        }

        stopForegroundCompat();
        notifyUiStateChanged();
    }

    private ParcelFileDescriptor establishTun() {
        try {
            return buildTun(true).establish();
        } catch (Exception ipv6Ex) {
            Log.w(TAG, "IPv6 TUN setup failed, falling back to IPv4-only TUN", ipv6Ex);
            return buildTun(false).establish();
        }
    }

    private Builder buildTun(boolean includeIpv6) {
        Builder builder = new Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(1500)
                .addAddress(VPN_LOCAL_IPV4, 24)
                .addDnsServer(VPN_DNS_IPV4)
                .addRoute(VPN_DNS_IPV4, 32)
                .allowFamily(OsConstants.AF_INET)
                .allowFamily(OsConstants.AF_INET6)
                .allowBypass()
                .setBlocking(true);

        if (includeIpv6) {
            builder.addAddress(VPN_LOCAL_IPV6, 128)
                    .addDnsServer(VPN_DNS_IPV6)
                    .addRoute(VPN_DNS_IPV6, 128);
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false);
        }

        Network underlying = activePhysicalNetwork;
        if (underlying != null) {
            builder.setUnderlyingNetworks(new Network[]{underlying});
        } else {
            builder.setUnderlyingNetworks(null);
        }

        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException ignored) {
        }

        Set<String> bypassed = prefs.getBypassedPackages();
        for (String pkg : bypassed) {
            try {
                builder.addDisallowedApplication(pkg);
            } catch (PackageManager.NameNotFoundException ignored) {
            }
        }

        return builder;
    }

    private void runPacketLoop() {
        ParcelFileDescriptor pfd = this.tunInterface;
        if (pfd == null) {
            return;
        }

        DnsMessage.BlockMode mode = AdShieldPrefs.BLOCK_MODE_NXDOMAIN.equals(prefs.getBlockMode())
                ? DnsMessage.BlockMode.NXDOMAIN
                : DnsMessage.BlockMode.NULL_IP;

        PacketDnsProcessor processor = new PacketDnsProcessor(
                blocklist,
                this::forwardUpstreamDns,
                mode,
                (domain, blocked) -> {
                    stats.recordQuery(domain, blocked);
                    long now = System.currentTimeMillis();
                    long prev = lastUiNotifyMs.get();
                    if (now - prev >= UI_THROTTLE_MS && lastUiNotifyMs.compareAndSet(prev, now)) {
                        if (blocked) {
                            updateNotification();
                        }
                        notifyUiStateChanged();
                    }
                }
        );

        byte[] buffer = new byte[MAX_PACKET_SIZE];
        FileInputStream in = new FileInputStream(pfd.getFileDescriptor());
        try {
            while (running.get() && !Thread.currentThread().isInterrupted()) {
                int len = in.read(buffer);
                if (len < 0) {
                    break;
                }
                if (len == 0) {
                    continue;
                }

                final byte[] packetCopy = Arrays.copyOf(buffer, len);
                ExecutorService pool = this.workerPool;
                if (pool == null || pool.isShutdown()) {
                    break;
                }
                pool.execute(() -> handlePacket(processor, packetCopy));
            }
        } catch (IOException e) {
            if (running.get()) {
                Log.w(TAG, "TUN read loop ended: " + e.getMessage());
            }
        }
    }

    private void handlePacket(PacketDnsProcessor processor, byte[] packet) {
        if (!running.get()) {
            return;
        }
        PacketDnsProcessor.Result result = processor.process(packet, packet.length);
        if (result == null || result.replyPacket == null) {
            return;
        }
        writeToTun(result.replyPacket);
    }

    private void writeToTun(byte[] replyPacket) {
        FileOutputStream out = this.tunOut;
        if (out == null || !running.get()) {
            return;
        }
        synchronized (writeLock) {
            try {
                out.write(replyPacket);
            } catch (IOException e) {
                if (running.get()) {
                    Log.w(TAG, "TUN write error: " + e.getMessage());
                }
            }
        }
    }

    private byte[] forwardUpstreamDns(byte[] dnsQuery) {
        List<InetAddress> candidates = buildUpstreamCandidates();
        Network physical = activePhysicalNetwork;

        for (InetAddress serverAddr : candidates) {
            byte[] reply = querySingleUpstream(dnsQuery, serverAddr, physical);
            if (reply != null) {
                return reply;
            }
        }
        return null;
    }

    private byte[] querySingleUpstream(byte[] dnsQuery, InetAddress serverAddr, Network physical) {
        try (DatagramSocket socket = new DatagramSocket()) {
            protect(socket);
            if (physical != null) {
                try {
                    physical.bindSocket(socket);
                } catch (IOException bindErr) {
                    Log.d(TAG, "bindSocket skipped for " + serverAddr + ": " + bindErr.getMessage());
                }
            }
            socket.setSoTimeout(DNS_ATTEMPT_TIMEOUT_MS);
            DatagramPacket outPacket = new DatagramPacket(
                    dnsQuery,
                    dnsQuery.length,
                    serverAddr,
                    PacketDnsProcessor.DNS_PORT
            );
            socket.send(outPacket);

            byte[] respBuf = new byte[4096];
            DatagramPacket inPacket = new DatagramPacket(respBuf, respBuf.length);
            socket.receive(inPacket);
            return Arrays.copyOf(respBuf, inPacket.getLength());
        } catch (IOException e) {
            return null;
        }
    }

    private List<InetAddress> buildUpstreamCandidates() {
        Set<InetAddress> ordered = new LinkedHashSet<>();
        String selected = prefs.getUpstreamDns();

        if (!AdShieldPrefs.UPSTREAM_AUTO.equals(selected)) {
            addNumericAddress(ordered, selected);
        }

        for (InetAddress sysDns : systemDnsServers) {
            if (!isInternalOrLoopback(sysDns)) {
                ordered.add(sysDns);
            }
        }

        for (String fallback : PUBLIC_FALLBACK_DNS) {
            addNumericAddress(ordered, fallback);
        }

        return new ArrayList<>(ordered);
    }

    private static void addNumericAddress(Set<InetAddress> out, String ip) {
        if (ip == null || ip.trim().isEmpty()) {
            return;
        }
        try {
            out.add(InetAddress.getByName(ip.trim()));
        } catch (IOException ignored) {
        }
    }

    private static boolean isInternalOrLoopback(InetAddress addr) {
        if (addr == null || addr.isLoopbackAddress() || addr.isAnyLocalAddress()) {
            return true;
        }
        String host = addr.getHostAddress();
        return VPN_DNS_IPV4.equals(host) || VPN_DNS_IPV6.equals(host)
                || VPN_LOCAL_IPV4.equals(host) || VPN_LOCAL_IPV6.equals(host);
    }

    private void registerNetworkMonitor() {
        if (connectivityManager == null) {
            return;
        }
        NetworkRequest request = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();

        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                refreshPhysicalNetworkInfo();
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                refreshPhysicalNetworkInfo();
            }

            @Override
            public void onLost(Network network) {
                refreshPhysicalNetworkInfo();
            }
        };

        try {
            connectivityManager.registerNetworkCallback(request, networkCallback);
        } catch (Exception e) {
            Log.w(TAG, "NetworkCallback registration failed", e);
        }
    }

    private void unregisterNetworkMonitor() {
        if (connectivityManager != null && networkCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(networkCallback);
            } catch (Exception ignored) {
            }
            networkCallback = null;
        }
    }

    private void refreshPhysicalNetworkInfo() {
        if (connectivityManager == null) {
            return;
        }
        Network best = null;
        List<InetAddress> dnsList = new ArrayList<>();

        Network[] networks = connectivityManager.getAllNetworks();
        for (Network net : networks) {
            NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(net);
            if (caps == null
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                continue;
            }
            LinkProperties lp = connectivityManager.getLinkProperties(net);
            if (lp == null) {
                continue;
            }
            boolean validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            if (best == null || validated) {
                best = net;
                dnsList = new ArrayList<>(lp.getDnsServers());
                if (validated) {
                    break;
                }
            }
        }

        activePhysicalNetwork = best;
        systemDnsServers = dnsList;

        if (running.get() && best != null) {
            try {
                setUnderlyingNetworks(new Network[]{best});
            } catch (Exception ignored) {
            }
        }
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.notification_channel_name),
                    NotificationManager.IMPORTANCE_MIN
            );
            channel.setDescription(getString(R.string.notification_channel_desc));
            channel.setShowBadge(false);
            channel.setSound(null, null);
            channel.enableVibration(false);
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.createNotificationChannel(channel);
            }
        }
    }

    private void updateNotification() {
        if (!running.get()) {
            return;
        }
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification());
        }
    }

    private Notification buildNotification() {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPending = PendingIntent.getActivity(
                this,
                0,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent stopIntent = new Intent(this, AdShieldVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPending = PendingIntent.getService(
                this,
                1,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        String content = getString(
                R.string.notification_text,
                stats.getTodayBlocked(),
                stats.getActiveRuleCount()
        );

        builder.setSmallIcon(R.drawable.ic_shield)
                .setContentTitle(getString(R.string.notification_title))
                .setContentText(content)
                .setContentIntent(openPending)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setPriority(Notification.PRIORITY_MIN)
                .addAction(new Notification.Action.Builder(
                        null,
                        getString(R.string.action_stop_protection),
                        stopPending
                ).build());

        return builder.build();
    }

    private void stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
    }

    private void notifyUiStateChanged() {
        Intent broadcast = new Intent(BROADCAST_STATE_CHANGED);
        broadcast.setPackage(getPackageName());
        sendBroadcast(broadcast);
    }
}
