package com.adshield.mobile.core;

/**
 * Coordinates packet parsing, DNS query inspection, blocklist matching, and response crafting.
 */
public final class PacketDnsProcessor {

    public static final int DNS_PORT = 53;
    public static final int DOT_PORT = 853;

    public interface UpstreamResolver {
        /**
         * Forwards a raw DNS wire query to an upstream resolver and returns the raw DNS reply,
         * or {@code null} on timeout/error.
         */
        byte[] resolve(byte[] dnsQuery);
    }

    public interface EventListener {
        void onDnsQueryProcessed(String domain, boolean blocked);
    }

    public static final class Result {
        public final byte[] replyPacket;
        public final String domain;
        public final boolean blocked;

        public Result(byte[] replyPacket, String domain, boolean blocked) {
            this.replyPacket = replyPacket;
            this.domain = domain;
            this.blocked = blocked;
        }
    }

    private final DomainBlocklist blocklist;
    private final UpstreamResolver upstreamResolver;
    private final DnsMessage.BlockMode blockMode;
    private final EventListener listener;

    public PacketDnsProcessor(
            DomainBlocklist blocklist,
            UpstreamResolver upstreamResolver,
            DnsMessage.BlockMode blockMode,
            EventListener listener
    ) {
        this.blocklist = blocklist;
        this.upstreamResolver = upstreamResolver;
        this.blockMode = blockMode != null ? blockMode : DnsMessage.BlockMode.NULL_IP;
        this.listener = listener;
    }

    /**
     * Processes one raw IP packet read from the TUN interface.
     *
     * @return a {@link Result} containing the reply packet to write back to TUN, or {@code null}
     *         if the packet is not a valid DNS query or upstream resolution failed.
     */
    public Result process(byte[] rawPacket, int length) {
        byte[] tcpReset = IpPacket.buildTcpResetIfSynForPorts(rawPacket, length, DOT_PORT, DNS_PORT);
        if (tcpReset != null) {
            return new Result(tcpReset, null, false);
        }

        IpPacket ipPacket = IpPacket.parseUdp(rawPacket, length);
        if (ipPacket == null || ipPacket.getDstPort() != DNS_PORT) {
            return null;
        }

        byte[] dnsPayload = ipPacket.getPayload();
        DnsMessage query = DnsMessage.parseQuery(dnsPayload);
        if (query == null) {
            return null;
        }

        String domain = query.getQuestionName();
        boolean blocked = blocklist.isBlocked(domain);
        if (listener != null) {
            listener.onDnsQueryProcessed(domain, blocked);
        }

        byte[] dnsReply;
        if (blocked) {
            dnsReply = query.buildBlockedResponse(blockMode);
        } else {
            dnsReply = upstreamResolver != null ? upstreamResolver.resolve(dnsPayload) : null;
        }

        if (dnsReply == null || dnsReply.length == 0) {
            return null;
        }

        byte[] replyIpPacket = ipPacket.buildUdpReply(dnsReply);
        return new Result(replyIpPacket, domain, blocked);
    }
}
