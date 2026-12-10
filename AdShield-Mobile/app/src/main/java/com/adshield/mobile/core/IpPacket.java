package com.adshield.mobile.core;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/**
 * Parses and constructs IPv4/IPv6 + UDP packets read from and written to an Android TUN interface.
 * Only UDP packets are decoded in full since local DNS interception operates on UDP port 53.
 */
public final class IpPacket {

    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;
    private static final int IPV4_MIN_HEADER = 20;
    private static final int IPV6_HEADER = 40;
    private static final int UDP_HEADER = 8;
    private static final int TCP_MIN_HEADER = 20;

    private final int version;
    private final int protocol;
    private final byte[] srcAddr;
    private final byte[] dstAddr;
    private final int srcPort;
    private final int dstPort;
    private final byte[] payload;

    private IpPacket(
            int version,
            int protocol,
            byte[] srcAddr,
            byte[] dstAddr,
            int srcPort,
            int dstPort,
            byte[] payload
    ) {
        this.version = version;
        this.protocol = protocol;
        this.srcAddr = srcAddr;
        this.dstAddr = dstAddr;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.payload = payload;
    }

    /**
     * Parses a raw IPv4 or IPv6 packet. Returns {@code null} if the packet is truncated,
     * malformed, or not a UDP packet.
     */
    public static IpPacket parseUdp(byte[] raw, int length) {
        if (raw == null || length < 1 || length > raw.length) {
            return null;
        }

        int version = (raw[0] >>> 4) & 0x0F;
        if (version == 4) {
            return parseIpv4Udp(raw, length);
        }
        if (version == 6) {
            return parseIpv6Udp(raw, length);
        }
        return null;
    }

    private static IpPacket parseIpv4Udp(byte[] raw, int length) {
        if (length < IPV4_MIN_HEADER + UDP_HEADER) {
            return null;
        }
        int ihl = (raw[0] & 0x0F) * 4;
        if (ihl < IPV4_MIN_HEADER || length < ihl + UDP_HEADER) {
            return null;
        }

        int totalLength = readUint16(raw, 2);
        if (totalLength < ihl + UDP_HEADER || totalLength > length) {
            return null;
        }

        int protocol = raw[9] & 0xFF;
        if (protocol != PROTO_UDP) {
            return null;
        }

        byte[] src = Arrays.copyOfRange(raw, 12, 16);
        byte[] dst = Arrays.copyOfRange(raw, 16, 20);
        return extractUdp(4, protocol, src, dst, raw, ihl, totalLength);
    }

    private static IpPacket parseIpv6Udp(byte[] raw, int length) {
        if (length < IPV6_HEADER + UDP_HEADER) {
            return null;
        }
        int payloadLength = readUint16(raw, 4);
        int totalLength = IPV6_HEADER + payloadLength;
        if (payloadLength < UDP_HEADER || totalLength > length) {
            return null;
        }

        int nextHeader = raw[6] & 0xFF;
        if (nextHeader != PROTO_UDP) {
            return null;
        }

        byte[] src = Arrays.copyOfRange(raw, 8, 24);
        byte[] dst = Arrays.copyOfRange(raw, 24, 40);
        return extractUdp(6, nextHeader, src, dst, raw, IPV6_HEADER, totalLength);
    }

    private static IpPacket extractUdp(
            int version,
            int protocol,
            byte[] src,
            byte[] dst,
            byte[] raw,
            int udpOffset,
            int ipTotalLength
    ) {
        int srcPort = readUint16(raw, udpOffset);
        int dstPort = readUint16(raw, udpOffset + 2);
        int udpLength = readUint16(raw, udpOffset + 4);
        if (udpLength < UDP_HEADER || udpOffset + udpLength > ipTotalLength) {
            return null;
        }

        byte[] udpPayload = Arrays.copyOfRange(raw, udpOffset + UDP_HEADER, udpOffset + udpLength);
        return new IpPacket(version, protocol, src, dst, srcPort, dstPort, udpPayload);
    }

    /**
     * Builds a complete IP+UDP reply packet swapping source and destination addresses/ports
     * and computing valid IPv4 and UDP checksums.
     */
    public byte[] buildUdpReply(byte[] replyPayload) {
        if (replyPayload == null) {
            throw new IllegalArgumentException("replyPayload cannot be null");
        }
        if (version == 4) {
            return buildIpv4UdpReply(replyPayload);
        }
        return buildIpv6UdpReply(replyPayload);
    }

    private byte[] buildIpv4UdpReply(byte[] replyPayload) {
        int udpLength = UDP_HEADER + replyPayload.length;
        int totalLength = IPV4_MIN_HEADER + udpLength;
        byte[] out = new byte[totalLength];

        // IPv4 header (IHL = 5 -> 20 bytes)
        out[0] = 0x45;
        out[1] = 0x00;
        writeUint16(out, 2, totalLength);
        writeUint16(out, 4, 0);
        writeUint16(out, 6, 0x4000); // Don't Fragment
        out[8] = 64; // TTL
        out[9] = (byte) PROTO_UDP;
        writeUint16(out, 10, 0); // Checksum placeholder

        // Swap src <-> dst
        System.arraycopy(dstAddr, 0, out, 12, 4);
        System.arraycopy(srcAddr, 0, out, 16, 4);

        // Compute IPv4 header checksum
        int ipChecksum = computeOnesComplementChecksum(out, 0, IPV4_MIN_HEADER, 0);
        writeUint16(out, 10, ipChecksum);

        // UDP header (swap ports)
        int udpOffset = IPV4_MIN_HEADER;
        writeUint16(out, udpOffset, dstPort);
        writeUint16(out, udpOffset + 2, srcPort);
        writeUint16(out, udpOffset + 4, udpLength);
        writeUint16(out, udpOffset + 6, 0);
        System.arraycopy(replyPayload, 0, out, udpOffset + UDP_HEADER, replyPayload.length);

        int udpChecksum = computeUdpChecksumIpv4(out, udpOffset, udpLength);
        writeUint16(out, udpOffset + 6, udpChecksum == 0 ? 0xFFFF : udpChecksum);
        return out;
    }

    private byte[] buildIpv6UdpReply(byte[] replyPayload) {
        int udpLength = UDP_HEADER + replyPayload.length;
        int totalLength = IPV6_HEADER + udpLength;
        byte[] out = new byte[totalLength];

        // IPv6 header
        out[0] = 0x60;
        out[1] = 0x00;
        out[2] = 0x00;
        out[3] = 0x00;
        writeUint16(out, 4, udpLength);
        out[6] = (byte) PROTO_UDP;
        out[7] = 64; // Hop Limit

        // Swap src <-> dst
        System.arraycopy(dstAddr, 0, out, 8, 16);
        System.arraycopy(srcAddr, 0, out, 24, 16);

        // UDP header (swap ports)
        int udpOffset = IPV6_HEADER;
        writeUint16(out, udpOffset, dstPort);
        writeUint16(out, udpOffset + 2, srcPort);
        writeUint16(out, udpOffset + 4, udpLength);
        writeUint16(out, udpOffset + 6, 0);
        System.arraycopy(replyPayload, 0, out, udpOffset + UDP_HEADER, replyPayload.length);

        int udpChecksum = computeUdpChecksumIpv6(out, udpOffset, udpLength);
        writeUint16(out, udpOffset + 6, udpChecksum == 0 ? 0xFFFF : udpChecksum);
        return out;
    }

    /**
     * If the raw packet is a TCP SYN targeting {@code targetPortA} or {@code targetPortB},
     * builds a valid IPv4/IPv6 TCP RST+ACK packet so local Private DNS probes (port 853) fail fast
     * instead of stalling until TCP handshake timeout. Returns {@code null} otherwise.
     */
    public static byte[] buildTcpResetIfSynForPorts(byte[] raw, int length, int targetPortA, int targetPortB) {
        if (raw == null || length < 1 || length > raw.length) {
            return null;
        }
        int version = (raw[0] >>> 4) & 0x0F;
        if (version == 4) {
            return buildIpv4TcpResetIfSyn(raw, length, targetPortA, targetPortB);
        }
        if (version == 6) {
            return buildIpv6TcpResetIfSyn(raw, length, targetPortA, targetPortB);
        }
        return null;
    }

    private static byte[] buildIpv4TcpResetIfSyn(byte[] raw, int length, int portA, int portB) {
        if (length < IPV4_MIN_HEADER + TCP_MIN_HEADER) {
            return null;
        }
        int ihl = (raw[0] & 0x0F) * 4;
        if (ihl < IPV4_MIN_HEADER || length < ihl + TCP_MIN_HEADER) {
            return null;
        }
        int totalLength = readUint16(raw, 2);
        if (totalLength < ihl + TCP_MIN_HEADER || totalLength > length || (raw[9] & 0xFF) != PROTO_TCP) {
            return null;
        }

        int tcpOffset = ihl;
        int srcPort = readUint16(raw, tcpOffset);
        int dstPort = readUint16(raw, tcpOffset + 2);
        if (dstPort != portA && dstPort != portB) {
            return null;
        }
        int tcpFlags = raw[tcpOffset + 13] & 0xFF;
        boolean isSyn = (tcpFlags & 0x02) != 0;
        boolean isRst = (tcpFlags & 0x04) != 0;
        if (!isSyn || isRst) {
            return null;
        }

        long clientSeq = readUint32(raw, tcpOffset + 4);
        int outLen = IPV4_MIN_HEADER + TCP_MIN_HEADER;
        byte[] out = new byte[outLen];
        out[0] = 0x45;
        writeUint16(out, 2, outLen);
        writeUint16(out, 6, 0x4000);
        out[8] = 64;
        out[9] = (byte) PROTO_TCP;
        System.arraycopy(raw, 16, out, 12, 4); // dst -> src
        System.arraycopy(raw, 12, out, 16, 4); // src -> dst
        writeUint16(out, 10, computeOnesComplementChecksum(out, 0, IPV4_MIN_HEADER, 0));

        int outTcp = IPV4_MIN_HEADER;
        writeUint16(out, outTcp, dstPort);
        writeUint16(out, outTcp + 2, srcPort);
        writeUint32(out, outTcp + 4, 0L);
        writeUint32(out, outTcp + 8, (clientSeq + 1L) & 0xFFFFFFFFL);
        out[outTcp + 12] = 0x50; // data offset = 5 (20 bytes)
        out[outTcp + 13] = 0x14; // RST | ACK

        long pseudoSum = sumWords(out, 12, 8) + PROTO_TCP + TCP_MIN_HEADER;
        int tcpChecksum = computeOnesComplementChecksum(out, outTcp, TCP_MIN_HEADER, pseudoSum);
        writeUint16(out, outTcp + 16, tcpChecksum);
        return out;
    }

    private static byte[] buildIpv6TcpResetIfSyn(byte[] raw, int length, int portA, int portB) {
        if (length < IPV6_HEADER + TCP_MIN_HEADER) {
            return null;
        }
        int payloadLength = readUint16(raw, 4);
        int totalLength = IPV6_HEADER + payloadLength;
        if (payloadLength < TCP_MIN_HEADER || totalLength > length || (raw[6] & 0xFF) != PROTO_TCP) {
            return null;
        }

        int tcpOffset = IPV6_HEADER;
        int srcPort = readUint16(raw, tcpOffset);
        int dstPort = readUint16(raw, tcpOffset + 2);
        if (dstPort != portA && dstPort != portB) {
            return null;
        }
        int tcpFlags = raw[tcpOffset + 13] & 0xFF;
        boolean isSyn = (tcpFlags & 0x02) != 0;
        boolean isRst = (tcpFlags & 0x04) != 0;
        if (!isSyn || isRst) {
            return null;
        }

        long clientSeq = readUint32(raw, tcpOffset + 4);
        int outLen = IPV6_HEADER + TCP_MIN_HEADER;
        byte[] out = new byte[outLen];
        out[0] = 0x60;
        writeUint16(out, 4, TCP_MIN_HEADER);
        out[6] = (byte) PROTO_TCP;
        out[7] = 64;
        System.arraycopy(raw, 24, out, 8, 16);  // dst -> src
        System.arraycopy(raw, 8, out, 24, 16);  // src -> dst

        int outTcp = IPV6_HEADER;
        writeUint16(out, outTcp, dstPort);
        writeUint16(out, outTcp + 2, srcPort);
        writeUint32(out, outTcp + 4, 0L);
        writeUint32(out, outTcp + 8, (clientSeq + 1L) & 0xFFFFFFFFL);
        out[outTcp + 12] = 0x50;
        out[outTcp + 13] = 0x14; // RST | ACK

        long pseudoSum = sumWords(out, 8, 32) + TCP_MIN_HEADER + PROTO_TCP;
        int tcpChecksum = computeOnesComplementChecksum(out, outTcp, TCP_MIN_HEADER, pseudoSum);
        writeUint16(out, outTcp + 16, tcpChecksum);
        return out;
    }

    private static long readUint32(byte[] buf, int offset) {
        return ((long) (buf[offset] & 0xFF) << 24)
                | ((long) (buf[offset + 1] & 0xFF) << 16)
                | ((long) (buf[offset + 2] & 0xFF) << 8)
                | (buf[offset + 3] & 0xFFL);
    }

    private static void writeUint32(byte[] buf, int offset, long value) {
        buf[offset] = (byte) ((value >>> 24) & 0xFF);
        buf[offset + 1] = (byte) ((value >>> 16) & 0xFF);
        buf[offset + 2] = (byte) ((value >>> 8) & 0xFF);
        buf[offset + 3] = (byte) (value & 0xFF);
    }

    private static int computeUdpChecksumIpv4(byte[] packet, int udpOffset, int udpLength) {
        long sum = 0;
        // IPv4 pseudo-header: src (4) + dst (4) + zero/proto (2) + udpLen (2)
        sum += sumWords(packet, 12, 8);
        sum += PROTO_UDP;
        sum += udpLength;
        return computeOnesComplementChecksum(packet, udpOffset, udpLength, sum);
    }

    private static int computeUdpChecksumIpv6(byte[] packet, int udpOffset, int udpLength) {
        long sum = 0;
        // IPv6 pseudo-header: src (16) + dst (16) + udpLen (4) + nextHeader (4)
        sum += sumWords(packet, 8, 32);
        sum += (udpLength >>> 16) & 0xFFFF;
        sum += udpLength & 0xFFFF;
        sum += PROTO_UDP;
        return computeOnesComplementChecksum(packet, udpOffset, udpLength, sum);
    }

    private static long sumWords(byte[] buf, int offset, int length) {
        long sum = 0;
        int end = offset + length;
        int i = offset;
        while (i + 1 < end) {
            sum += ((buf[i] & 0xFF) << 8) | (buf[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += (buf[i] & 0xFF) << 8;
        }
        return sum;
    }

    private static int computeOnesComplementChecksum(byte[] buf, int offset, int length, long initialSum) {
        long sum = initialSum + sumWords(buf, offset, length);
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    public static int readUint16(byte[] buf, int offset) {
        return ((buf[offset] & 0xFF) << 8) | (buf[offset + 1] & 0xFF);
    }

    public static void writeUint16(byte[] buf, int offset, int value) {
        buf[offset] = (byte) ((value >>> 8) & 0xFF);
        buf[offset + 1] = (byte) (value & 0xFF);
    }

    public int getVersion() {
        return version;
    }

    public int getProtocol() {
        return protocol;
    }

    public byte[] getSrcAddr() {
        return Arrays.copyOf(srcAddr, srcAddr.length);
    }

    public byte[] getDstAddr() {
        return Arrays.copyOf(dstAddr, dstAddr.length);
    }

    public String getSrcIpString() {
        try {
            return InetAddress.getByAddress(srcAddr).getHostAddress();
        } catch (UnknownHostException e) {
            return "";
        }
    }

    public int getSrcPort() {
        return srcPort;
    }

    public int getDstPort() {
        return dstPort;
    }

    public byte[] getPayload() {
        return Arrays.copyOf(payload, payload.length);
    }
}
