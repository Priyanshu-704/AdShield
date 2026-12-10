package com.adshield.mobile.core;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests for the pure-Java IP/UDP packet codec, DNS parser/builder, and domain blocklist.
 */
public class CoreEngineTest {

    @Test
    public void testBlocklistParentAndAllowlistPrecedence() throws Exception {
        String rules = ""
                + "# Comment\n"
                + "doubleclick.net\n"
                + "0.0.0.0 unityads.unity3d.com\n"
                + "||applovin.com^\n"
                + "||youtube.com/api/stats/ads\n"; // path rule must be ignored at DNS level

        DomainBlocklist blocklist = new DomainBlocklist();
        blocklist.load(
                new ByteArrayInputStream(rules.getBytes(StandardCharsets.UTF_8)),
                Collections.singletonList("custom-ad.example"),
                Collections.singletonList("allowed.doubleclick.net")
        );

        assertTrue(blocklist.isBlocked("doubleclick.net"));
        assertTrue(blocklist.isBlocked("googleads.g.doubleclick.net."));
        assertTrue(blocklist.isBlocked("unityads.unity3d.com"));
        assertTrue(blocklist.isBlocked("rt.applovin.com"));
        assertTrue(blocklist.isBlocked("sub.custom-ad.example"));

        assertFalse(blocklist.isBlocked("allowed.doubleclick.net"));
        assertFalse(blocklist.isBlocked("sub.allowed.doubleclick.net"));
        assertFalse(blocklist.isBlocked("youtube.com"));
        assertFalse(blocklist.isBlocked("example.org"));
    }

    @Test
    public void testDnsQueryParsingAndNullIpBlockResponse() {
        byte[] queryBytes = DnsMessage.createQueryPacket(0x1A2B, "pagead2.googlesyndication.com", DnsMessage.TYPE_A);
        DnsMessage parsed = DnsMessage.parseQuery(queryBytes);
        assertNotNull(parsed);
        assertEquals(0x1A2B, parsed.getTransactionId());
        assertEquals("pagead2.googlesyndication.com", parsed.getQuestionName());
        assertEquals(DnsMessage.TYPE_A, parsed.getQuestionType());

        byte[] reply = parsed.buildBlockedResponse(DnsMessage.BlockMode.NULL_IP);
        assertEquals(0x1A2B, IpPacket.readUint16(reply, 0));
        int flags = IpPacket.readUint16(reply, 2);
        assertEquals(0x8000, flags & 0x8000); // QR = 1 (response)
        assertEquals(0, flags & 0x000F); // NOERROR
        assertEquals(1, IpPacket.readUint16(reply, 6)); // ANCOUNT = 1
        // Last 4 bytes must be 0.0.0.0
        assertEquals(0, reply[reply.length - 4]);
        assertEquals(0, reply[reply.length - 3]);
        assertEquals(0, reply[reply.length - 2]);
        assertEquals(0, reply[reply.length - 1]);
    }

    @Test
    public void testDnsNxdomainResponse() {
        byte[] queryBytes = DnsMessage.createQueryPacket(0x4242, "ads.example.com", DnsMessage.TYPE_HTTPS);
        DnsMessage parsed = DnsMessage.parseQuery(queryBytes);
        assertNotNull(parsed);

        byte[] reply = parsed.buildBlockedResponse(DnsMessage.BlockMode.NXDOMAIN);
        assertEquals(0x4242, IpPacket.readUint16(reply, 0));
        int flags = IpPacket.readUint16(reply, 2);
        assertEquals(3, flags & 0x000F); // NXDOMAIN
        assertEquals(0, IpPacket.readUint16(reply, 6)); // ANCOUNT = 0
    }

    @Test
    public void testIpv4AndIpv6PacketRoundTripWithProcessor() throws Exception {
        DomainBlocklist blocklist = new DomainBlocklist();
        blocklist.replaceRules(
                Collections.singletonList("ads.blocked.test"),
                Collections.emptyList()
        );

        AtomicBoolean upstreamCalled = new AtomicBoolean(false);
        PacketDnsProcessor processor = new PacketDnsProcessor(
                blocklist,
                query -> {
                    upstreamCalled.set(true);
                    return DnsMessage.parseQuery(query).buildBlockedResponse(DnsMessage.BlockMode.NXDOMAIN);
                },
                DnsMessage.BlockMode.NULL_IP,
                null
        );

        // 1. Blocked IPv4 DNS query -> should not call upstream
        byte[] blockedDns = DnsMessage.createQueryPacket(0x9988, "metrics.ads.blocked.test", DnsMessage.TYPE_A);
        byte[] ipv4Packet = buildRawIpv4UdpPacket(
                new byte[]{10, 88, 0, 1},
                new byte[]{10, 88, 0, 2},
                51234,
                53,
                blockedDns
        );

        PacketDnsProcessor.Result blockedResult = processor.process(ipv4Packet, ipv4Packet.length);
        assertNotNull(blockedResult);
        assertTrue(blockedResult.blocked);
        assertFalse(upstreamCalled.get());
        assertEquals("metrics.ads.blocked.test", blockedResult.domain);

        IpPacket replyIp = IpPacket.parseUdp(blockedResult.replyPacket, blockedResult.replyPacket.length);
        assertNotNull(replyIp);
        assertEquals(4, replyIp.getVersion());
        assertEquals(53, replyIp.getSrcPort());
        assertEquals(51234, replyIp.getDstPort());
        assertArrayEquals(new byte[]{10, 88, 0, 2}, replyIp.getSrcAddr());
        assertArrayEquals(new byte[]{10, 88, 0, 1}, replyIp.getDstAddr());

        // 2. Allowed IPv6 DNS query -> should call upstream
        byte[] allowedDns = DnsMessage.createQueryPacket(0x1122, "api.github.com", DnsMessage.TYPE_AAAA);
        byte[] ipv6Src = new byte[]{(byte) 0xfd, (byte) 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        byte[] ipv6Dst = new byte[]{(byte) 0xfd, (byte) 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
        byte[] ipv6Packet = buildRawIpv6UdpPacket(ipv6Src, ipv6Dst, 44444, 53, allowedDns);

        PacketDnsProcessor.Result allowedResult = processor.process(ipv6Packet, ipv6Packet.length);
        assertNotNull(allowedResult);
        assertFalse(allowedResult.blocked);
        assertTrue(upstreamCalled.get());

        IpPacket replyIpv6 = IpPacket.parseUdp(allowedResult.replyPacket, allowedResult.replyPacket.length);
        assertNotNull(replyIpv6);
        assertEquals(6, replyIpv6.getVersion());
        assertEquals(53, replyIpv6.getSrcPort());
        assertEquals(44444, replyIpv6.getDstPort());
    }

    @Test
    public void testNonDnsPacketIgnored() {
        DomainBlocklist blocklist = new DomainBlocklist();
        PacketDnsProcessor processor = new PacketDnsProcessor(
                blocklist,
                q -> q,
                DnsMessage.BlockMode.NULL_IP,
                null
        );
        byte[] nonDns = buildRawIpv4UdpPacket(
                new byte[]{10, 88, 0, 1},
                new byte[]{10, 88, 0, 2},
                51234,
                443,
                new byte[]{1, 2, 3, 4}
        );
        assertNull(processor.process(nonDns, nonDns.length));
    }

    @Test
    public void testPrivateDnsTcpSynReturnsFastRst() {
        DomainBlocklist blocklist = new DomainBlocklist();
        PacketDnsProcessor processor = new PacketDnsProcessor(
                blocklist,
                q -> q,
                DnsMessage.BlockMode.NULL_IP,
                null
        );

        // IPv4 TCP SYN to port 853 (Android Private DNS probe)
        byte[] ipv4Syn = buildRawIpv4TcpSyn(
                new byte[]{10, 88, 0, 1},
                new byte[]{10, 88, 0, 2},
                45000,
                PacketDnsProcessor.DOT_PORT,
                0x12345678L
        );
        PacketDnsProcessor.Result ipv4Res = processor.process(ipv4Syn, ipv4Syn.length);
        assertNotNull(ipv4Res);
        assertFalse(ipv4Res.blocked);
        assertNull(ipv4Res.domain);
        assertEquals(0x14, ipv4Res.replyPacket[20 + 13] & 0xFF); // RST | ACK
        assertEquals(PacketDnsProcessor.DOT_PORT, IpPacket.readUint16(ipv4Res.replyPacket, 20));
        assertEquals(45000, IpPacket.readUint16(ipv4Res.replyPacket, 22));

        // IPv6 TCP SYN to port 853
        byte[] ipv6Src = new byte[]{(byte) 0xfd, (byte) 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        byte[] ipv6Dst = new byte[]{(byte) 0xfd, (byte) 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
        byte[] ipv6Syn = buildRawIpv6TcpSyn(ipv6Src, ipv6Dst, 45001, PacketDnsProcessor.DOT_PORT, 100L);
        PacketDnsProcessor.Result ipv6Res = processor.process(ipv6Syn, ipv6Syn.length);
        assertNotNull(ipv6Res);
        assertEquals(0x14, ipv6Res.replyPacket[40 + 13] & 0xFF);
    }

    private static byte[] buildRawIpv4TcpSyn(
            byte[] src,
            byte[] dst,
            int srcPort,
            int dstPort,
            long seq
    ) {
        byte[] pkt = new byte[40];
        pkt[0] = 0x45;
        IpPacket.writeUint16(pkt, 2, 40);
        pkt[8] = 64;
        pkt[9] = IpPacket.PROTO_TCP;
        System.arraycopy(src, 0, pkt, 12, 4);
        System.arraycopy(dst, 0, pkt, 16, 4);
        IpPacket.writeUint16(pkt, 20, srcPort);
        IpPacket.writeUint16(pkt, 22, dstPort);
        pkt[24] = (byte) ((seq >>> 24) & 0xFF);
        pkt[25] = (byte) ((seq >>> 16) & 0xFF);
        pkt[26] = (byte) ((seq >>> 8) & 0xFF);
        pkt[27] = (byte) (seq & 0xFF);
        pkt[32] = 0x50;
        pkt[33] = 0x02; // SYN
        return pkt;
    }

    private static byte[] buildRawIpv6TcpSyn(
            byte[] src,
            byte[] dst,
            int srcPort,
            int dstPort,
            long seq
    ) {
        byte[] pkt = new byte[60];
        pkt[0] = 0x60;
        IpPacket.writeUint16(pkt, 4, 20);
        pkt[6] = IpPacket.PROTO_TCP;
        pkt[7] = 64;
        System.arraycopy(src, 0, pkt, 8, 16);
        System.arraycopy(dst, 0, pkt, 24, 16);
        IpPacket.writeUint16(pkt, 40, srcPort);
        IpPacket.writeUint16(pkt, 42, dstPort);
        pkt[44] = (byte) ((seq >>> 24) & 0xFF);
        pkt[45] = (byte) ((seq >>> 16) & 0xFF);
        pkt[46] = (byte) ((seq >>> 8) & 0xFF);
        pkt[47] = (byte) (seq & 0xFF);
        pkt[52] = 0x50;
        pkt[53] = 0x02; // SYN
        return pkt;
    }

    private static byte[] buildRawIpv4UdpPacket(
            byte[] src,
            byte[] dst,
            int srcPort,
            int dstPort,
            byte[] payload
    ) {
        int udpLen = 8 + payload.length;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x45;
        IpPacket.writeUint16(pkt, 2, totalLen);
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        System.arraycopy(src, 0, pkt, 12, 4);
        System.arraycopy(dst, 0, pkt, 16, 4);
        IpPacket.writeUint16(pkt, 20, srcPort);
        IpPacket.writeUint16(pkt, 22, dstPort);
        IpPacket.writeUint16(pkt, 24, udpLen);
        System.arraycopy(payload, 0, pkt, 28, payload.length);
        return pkt;
    }

    private static byte[] buildRawIpv6UdpPacket(
            byte[] src,
            byte[] dst,
            int srcPort,
            int dstPort,
            byte[] payload
    ) {
        int udpLen = 8 + payload.length;
        int totalLen = 40 + udpLen;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x60;
        IpPacket.writeUint16(pkt, 4, udpLen);
        pkt[6] = 17; // UDP
        pkt[7] = 64;
        System.arraycopy(src, 0, pkt, 8, 16);
        System.arraycopy(dst, 0, pkt, 24, 16);
        IpPacket.writeUint16(pkt, 40, srcPort);
        IpPacket.writeUint16(pkt, 42, dstPort);
        IpPacket.writeUint16(pkt, 44, udpLen);
        System.arraycopy(payload, 0, pkt, 48, payload.length);
        return pkt;
    }
}
